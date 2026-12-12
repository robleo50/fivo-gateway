#!/bin/sh
# Installs, upgrades or removes the Fivo gateway on Linux.
#
# Run it as root with the one line Linkworks sends. That line downloads this script from the
# release, compares its SHA-256 with the hash Linkworks sent separately, and only then runs it:
#
#   sh install.sh --version gateway-v1.2.3 [--url https://gw.fivo.io] [--proxy http://host:port]
#                 [--remote-update off|on]
#   sh install.sh --uninstall [--remove-state]
#
# With Docker on the host: pulls the gateway image by the digest written into this script
# when the release was built, keeps the state in the named volume "fivo-gateway", asks for
# the one-time enrollment code with the input hidden, enrolls once in a throwaway container
# with the code on standard input, and runs the gateway with --restart unless-stopped.
#
# Without Docker: downloads fivo-gateway-linux-x64.cjs, compares it with the SHA-256 written
# into this script, and installs a systemd unit that runs it as its own system user with a
# 0700 state folder. That path needs Node 26 on the PATH; this script never installs Node.
#
# --from <dir> uses a fivo-gateway-linux-x64.cjs and an update-runner.sh already in <dir>
# instead of downloading (offline installs; always the systemd path). The same hashes are
# checked.
#
# Remote updates. Fivo can ask this gateway to move to a newer release: the gateway checks
# the command signed by Fivo and leaves a request, and update-runner.sh, which this script
# installs with two systemd units (fivo-gateway-update.path and .service, root), downloads
# that release's install.sh itself, checks it against the release's SHA256SUMS and runs it.
# Root trusts nothing the gateway's user can write, so this script keeps three files only
# root can change: /etc/fivo-gateway/remote_update (the switch), /etc/fivo-gateway/proxy
# and /opt/fivo-gateway/VERSION. To refuse every update pushed from outside, run with
# --remote-update off (or set remote_update=off in the environment): the switch says "off",
# the gateway refuses the command, the runner refuses the request, and the path unit is not
# enabled. --remote-update on turns it back on; without the argument an upgrade keeps what
# was set. With Docker the gateway is updated by pulling a newer image, never remotely.
#
# The enrollment code is never an argument, is never written to a file or a log, and is
# cleared afterwards. Run again with a newer --version (and that version's script) to
# upgrade in place; the state is kept.
set -eu

# --- Filled in by the release workflow (apps/gateway/release/pin-installers.mjs). ---
# In the source tree these are placeholders, and the script refuses to run.
RELEASE_VERSION='@@VERSION@@'
CJS_SHA256='@@SHA256_LINUX_CJS@@'
RUNNER_SHA256='@@SHA256_UPDATE_RUNNER_SH@@'
IMAGE_DIGEST='@@IMAGE_DIGEST@@'
# --- End of the release block. ---

RELEASE_BASE='https://github.com/robleo50/fivo-gateway/releases/download'
IMAGE_NAME='ghcr.io/robleo50/fivo-gateway'
BUNDLE='fivo-gateway-linux-x64.cjs'
RUNNER='update-runner.sh'
NAME='fivo-gateway'
STATE='/var/lib/fivo-gateway'
PROGRAM='/opt/fivo-gateway'
UNITS='/etc/systemd/system'
ENV_FILE='/etc/fivo-gateway.env'
# Root-owned settings the update runner reads. The gateway's user can read the switch only.
ETC='/etc/fivo-gateway'
WRAPPER='/usr/local/bin/fivo-gateway'

VERSION=''
URL='https://gw.fivo.io'
PROXY=''
FROM=''
# off, on, or empty: keep what the state folder says. The environment form is remote_update=off.
REMOTE_UPDATE=${remote_update:-}
TEST_ROOT=''
ALLOW_UNPINNED=0
UNINSTALL=0
REMOVE_STATE=0
TEMP=''
SAVED_TTY=''
CODE=''

say() { printf '%s\n' "$*"; }
warn() { printf '%s\n' "$*" >&2; }
cleanup() {
  if [ -n "$SAVED_TTY" ]; then stty "$SAVED_TTY" 2>/dev/null || true; fi
  if [ -n "$TEMP" ] && [ -d "$TEMP" ]; then rm -rf "$TEMP"; fi
}
stop() {
  warn "install.sh: $*"
  exit 1
}
trap cleanup EXIT
trap 'exit 130' INT TERM

need_value() {
  if [ "$#" -lt 2 ] || [ -z "$2" ]; then stop "$1 needs a value."; fi
}
while [ "$#" -gt 0 ]; do
  case "$1" in
    --version) need_value "$@"; VERSION=$2; shift 2 ;;
    --url) need_value "$@"; URL=$2; shift 2 ;;
    --proxy) need_value "$@"; PROXY=$2; shift 2 ;;
    --from) need_value "$@"; FROM=$2; shift 2 ;;
    --remote-update) need_value "$@"; REMOTE_UPDATE=$2; shift 2 ;;
    # Tests only, with --from: every path this script writes is put under this folder.
    --test-root) need_value "$@"; TEST_ROOT=$2; shift 2 ;;
    --allow-unpinned) ALLOW_UNPINNED=1; shift ;;
    --uninstall) UNINSTALL=1; shift ;;
    --remove-state) REMOVE_STATE=1; shift ;;
    -h | --help) sed -n '2,39p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) stop "unknown argument: $1 (see --help)." ;;
  esac
done

if [ -n "$TEST_ROOT" ]; then
  [ -d "$TEST_ROOT" ] || stop "--test-root: no such folder: $TEST_ROOT"
  STATE="$TEST_ROOT$STATE"
  PROGRAM="$TEST_ROOT$PROGRAM"
  UNITS="$TEST_ROOT$UNITS"
  ENV_FILE="$TEST_ROOT$ENV_FILE"
  ETC="$TEST_ROOT$ETC"
  WRAPPER="$TEST_ROOT$WRAPPER"
fi
UNIT="$UNITS/fivo-gateway.service"
UPDATE_PATH_UNIT="$UNITS/fivo-gateway-update.path"
UPDATE_SERVICE_UNIT="$UNITS/fivo-gateway-update.service"

is_sha256() {
  [ "${#1}" -eq 64 ] || return 1
  case "$1" in *[!0-9a-f]*) return 1 ;; esac
  return 0
}

has() { command -v "$1" >/dev/null 2>&1; }

# Tells Fivo that this gateway is being uninstalled (`fivo-gateway goodbye`, M12 C). It runs
# before anything is stopped or deleted, while the program, the identity and the certificate
# are still here. Fivo then shows the gateway as "Removed from host"; revoking it stays a
# person's step. Best effort: the program tries once, for 10 seconds, and prints one line.
# If it is missing or fails, one line says so and the uninstall goes on as before.
NOT_TOLD='Fivo was not told; revoke the gateway on the Gateways page.'
goodbye() {
  if [ "$REMOVE_STATE" -eq 1 ]; then set -- goodbye --state-removed; else set -- goodbye; fi
  if has docker && docker container inspect "$NAME" >/dev/null 2>&1; then
    told=1
    if [ "$(docker container inspect --format '{{.State.Running}}' "$NAME" 2>/dev/null)" = 'true' ]; then
      docker exec "$NAME" fivo-gateway "$@" && told=0
    else
      # A stopped container: one run of the same image on the state volume, never pulled.
      image=$(docker container inspect --format '{{.Config.Image}}' "$NAME" 2>/dev/null) || image=''
      proxy=$(docker container inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "$NAME" 2>/dev/null |
        sed -n 's/^HTTPS_PROXY=//p' | head -n 1) || proxy=''
      if [ -n "$image" ] && [ -n "$proxy" ]; then
        # Named, not given: docker takes the value from this environment.
        HTTPS_PROXY="$proxy" docker run --rm --pull never -e HTTPS_PROXY -v "$NAME:$STATE" "$image" "$@" && told=0
      elif [ -n "$image" ]; then
        docker run --rm --pull never -v "$NAME:$STATE" "$image" "$@" && told=0
      fi
    fi
    if [ "$told" -ne 0 ]; then say "$NOT_TOLD"; fi
  fi
  if [ -f "$UNIT" ]; then
    told=1
    if [ -x "$WRAPPER" ] && has runuser; then
      proxy=''
      if [ -f "$ENV_FILE" ]; then proxy=$(sed -n 's/^HTTPS_PROXY=//p' "$ENV_FILE" | head -n 1); fi
      if [ -n "$proxy" ]; then
        HTTPS_PROXY="$proxy" runuser -u "$NAME" -- "$WRAPPER" "$@" && told=0
      else
        runuser -u "$NAME" -- "$WRAPPER" "$@" && told=0
      fi
    fi
    if [ "$told" -ne 0 ]; then say "$NOT_TOLD"; fi
  fi
}

# The state volume or folder is removed only with --remove-state.
uninstall() {
  goodbye
  found=0
  if has docker && docker container inspect "$NAME" >/dev/null 2>&1; then
    docker rm -f "$NAME" >/dev/null
    say "Removed the container $NAME."
    found=1
  fi
  if [ -f "$UNIT" ]; then
    systemctl disable --now "$NAME-update.path" >/dev/null 2>&1 || true
    systemctl disable --now "$NAME.service" >/dev/null 2>&1 || true
    rm -f "$UNIT" "$UPDATE_PATH_UNIT" "$UPDATE_SERVICE_UNIT"
    systemctl daemon-reload || true
    say "Removed the service $NAME."
    found=1
  fi
  if [ -f "$PROGRAM/fivo-gateway.cjs" ]; then rm -rf "$PROGRAM" "$PROGRAM.prev"; fi
  rm -f "$WRAPPER" "$ENV_FILE"
  rm -rf "$ETC"
  if [ "$found" -eq 0 ]; then say 'No Fivo gateway service or container on this machine.'; fi
  if [ "$REMOVE_STATE" -eq 1 ]; then
    if has docker && docker volume inspect "$NAME" >/dev/null 2>&1; then
      docker volume rm "$NAME" >/dev/null
      say "Removed the state volume $NAME (keys, certificate, queue, log)."
    fi
    if [ -d "$STATE" ]; then
      rm -rf "$STATE"
      say "Removed the state folder $STATE (keys, certificate, queue, log)."
    fi
    if id "$NAME" >/dev/null 2>&1 && has userdel; then userdel "$NAME" >/dev/null 2>&1 || true; fi
  else
    say 'The state (keys, certificate, queue, log) is kept. Add --remove-state to delete it.'
  fi
  say ''
  say 'One step is left, and only Linkworks can do it: Rob must also revoke this gateway in'
  say 'the Gateways tab of Fivo, so its certificate stops being accepted.'
}

# Reads the one-time code into CODE: hidden on a terminal, one line when piped.
read_code() {
  CODE=''
  if [ -t 0 ]; then
    printf 'One-time enrollment code (nothing you type or paste is shown): ' >&2
    SAVED_TTY=$(stty -g)
    stty -echo
    IFS= read -r CODE || true
    stty "$SAVED_TTY"
    SAVED_TTY=''
    printf '\n' >&2
  else
    IFS= read -r CODE || true
  fi
  if [ -z "$CODE" ]; then stop 'no enrollment code was given. Run this again to enroll.'; fi
}

sha256_of() {
  if has sha256sum; then
    sha256sum "$1" | cut -d ' ' -f 1
  elif has shasum; then
    shasum -a 256 "$1" | cut -d ' ' -f 1
  else
    stop 'neither sha256sum nor shasum is on this machine: the download cannot be checked.'
  fi
}

install_docker() {
  image="$IMAGE_NAME@$IMAGE_DIGEST"
  say "Pulling $image ..."
  docker pull "$image" >/dev/null || stop 'the image could not be pulled. Nothing was installed.'
  docker volume create "$NAME" >/dev/null
  if [ -n "$PROXY" ]; then
    # Named, not given: docker takes the value from this environment, so it is not an argument.
    export HTTPS_PROXY="$PROXY"
    set -- -e HTTPS_PROXY
  else
    set --
  fi
  if docker run --rm -v "$NAME:$STATE" --entrypoint /bin/sh "$image" -c "test -f $STATE/identity.json"; then
    say 'Already enrolled: the enrollment in the state volume is kept.'
  else
    read_code
    # printf is a shell builtin: the code goes down the pipe and is on no command line.
    if printf '%s\n' "$CODE" | docker run --rm -i -v "$NAME:$STATE" "$@" "$image" enroll --url "$URL"; then
      CODE=''
    else
      CODE=''
      stop 'enrollment failed. Run this again with a new code.'
    fi
  fi
  # How this gateway is installed, and the host's update switch, for the gateway to report.
  # A container is updated by pulling a newer image: it refuses a remote update either way.
  case "$REMOTE_UPDATE" in
    off) switch="printf 'off\\n' >$STATE/remote_update" ;;
    on) switch="rm -f $STATE/remote_update" ;;
    *) switch='true' ;;
  esac
  docker run --rm -v "$NAME:$STATE" --entrypoint /bin/sh "$image" -c "printf 'docker\\n' >$STATE/install_kind && $switch" ||
    warn 'could not write the install kind into the state volume; the gateway reports "manual".'
  if docker container inspect "$NAME" >/dev/null 2>&1; then docker rm -f "$NAME" >/dev/null; fi
  docker run -d --name "$NAME" --restart unless-stopped -v "$NAME:$STATE" "$@" "$image" >/dev/null
  say "The gateway container $NAME is running ($VERSION)."
  say ''
  say 'fivo-gateway diagnose:'
  docker exec "$NAME" fivo-gateway diagnose || {
    warn 'diagnose reported a problem (the lines marked FAIL above). The gateway stays installed.'
    exit 3
  }
}

as_gateway_user() {
  if has runuser; then
    runuser -u "$NAME" -- "$@"
  else
    stop 'runuser is not on this machine (it comes with util-linux).'
  fi
}

# The first word of a switch file, in lower case. Empty when there is none.
switch_word() {
  if [ -f "$1" ]; then head -n 1 "$1" | tr -d ' \t\r\n' | tr '[:upper:]' '[:lower:]'; fi
}

# Writes what the gateway reports and what the update runner trusts.
#   <state>/install_kind             for the gateway to report.
#   /etc/fivo-gateway/remote_update  the switch, root-owned, 0644: "allowed" or "off". The
#                                    runner takes only this one as "allowed".
#   /etc/fivo-gateway/proxy          root-owned, 0600: the proxy the runner downloads through.
#   /opt/fivo-gateway/VERSION        root-owned: what is installed, for "strictly newer".
# An install from before these files kept the switch in the state folder: an "off" there
# is carried over once. It can never turn the switch on.
write_host_files() {
  printf 'systemd\n' >"$STATE/install_kind"
  chmod 0644 "$STATE/install_kind"
  if [ -z "$TEST_ROOT" ]; then chown "$NAME:$NAME" "$STATE/install_kind"; fi
  install -d -m 0755 "$ETC"
  switch=$REMOTE_UPDATE
  if [ -z "$switch" ]; then
    switch=on
    if [ "$(switch_word "$ETC/remote_update")" = 'off' ] || [ "$(switch_word "$STATE/remote_update")" = 'off' ]; then
      switch=off
    fi
  fi
  if [ "$switch" = 'off' ]; then
    printf 'off\n' >"$ETC/remote_update"
  else
    printf 'allowed\n' >"$ETC/remote_update"
  fi
  chmod 0644 "$ETC/remote_update"
  # The old place is not kept: one switch, in one place.
  rm -f "$STATE/remote_update"
  rm -f "$ETC/proxy"
  if [ -n "$PROXY" ]; then (umask 077 && printf '%s\n' "$PROXY" >"$ETC/proxy"); fi
  printf '%s\n' "$VERSION" >"$PROGRAM/VERSION"
  chmod 0644 "$PROGRAM/VERSION"
}

# True when the host's switch says remote updates are off.
remote_update_off() {
  [ "$(switch_word "$ETC/remote_update")" = 'off' ]
}

install_systemd() {
  # An upgrade without --proxy keeps the proxy the service already had.
  if [ -z "$PROXY" ] && [ -f "$ENV_FILE" ]; then
    PROXY=$(sed -n 's/^HTTPS_PROXY=//p' "$ENV_FILE" | head -n 1)
  fi
  # 1. The bundle and the update runner, in one folder: a new temporary one, or --from.
  if [ -n "$FROM" ]; then
    [ -d "$FROM" ] || stop "--from: no such folder: $FROM"
    source_dir=$FROM
  else
    TEMP=$(mktemp -d)
    source_dir=$TEMP
    has curl || stop 'curl is needed to download the gateway.'
    for name in "$BUNDLE" "$RUNNER"; do
      say "Downloading $name ..."
      if [ -n "$PROXY" ]; then
        curl -fsSL --proto '=https' --tlsv1.2 --proxy "$PROXY" -o "$TEMP/$name" "$RELEASE_BASE/$VERSION/$name" ||
          stop "could not download $name of $VERSION from GitHub. Nothing was installed."
      else
        curl -fsSL --proto '=https' --tlsv1.2 -o "$TEMP/$name" "$RELEASE_BASE/$VERSION/$name" ||
          stop "could not download $name of $VERSION from GitHub. Nothing was installed."
      fi
    done
  fi
  [ -f "$source_dir/$BUNDLE" ] || stop "missing $BUNDLE. Nothing was installed."
  [ -f "$source_dir/$RUNNER" ] || stop "missing $RUNNER. Nothing was installed."

  # 2. Check both before anything is installed.
  if [ "$PINNED" -eq 1 ]; then
    for pair in "$BUNDLE:$CJS_SHA256" "$RUNNER:$RUNNER_SHA256"; do
      name=${pair%%:*}
      expected=${pair##*:}
      actual=$(sha256_of "$source_dir/$name")
      if [ "$actual" != "$expected" ]; then
        stop "SHA-256 mismatch for $name: expected $expected, got $actual. Nothing was installed."
      fi
    done
    say "Checked: the SHA-256 of $BUNDLE and $RUNNER matches $RELEASE_VERSION."
  fi

  # 3. What the host must already have. Node is never installed from here.
  has node || stop 'Node 26 is needed and "node" is not on the PATH. Install Node 26 (or Docker) and run this again. Nothing was installed.'
  node_version=$(node --version)
  case "$node_version" in
    v26.*) ;;
    *) stop "Node 26 is needed; \"node\" on the PATH is $node_version. Install Node 26 (or Docker) and run this again. Nothing was installed." ;;
  esac
  node_path=$(command -v node)
  has systemctl || stop 'neither Docker nor systemd is on this machine. Nothing was installed.'

  # 4. Its own user, the program, a state folder closed to everyone else.
  if ! id "$NAME" >/dev/null 2>&1; then
    useradd --system --user-group --home-dir "$STATE" --no-create-home --shell /usr/sbin/nologin "$NAME"
  fi
  install -d -m 0755 "$PROGRAM"
  install -m 0644 "$source_dir/$BUNDLE" "$PROGRAM/fivo-gateway.cjs"
  install -m 0755 "$source_dir/$RUNNER" "$PROGRAM/$RUNNER"
  install -d -m 0700 -o "$NAME" -g "$NAME" "$STATE"
  install -d -m 0700 -o "$NAME" -g "$NAME" "$STATE/update"
  write_host_files
  printf '#!/bin/sh\nexec "%s" %s/fivo-gateway.cjs "$@"\n' "$node_path" "$PROGRAM" >"$WRAPPER"
  chmod 0755 "$WRAPPER"
  if [ -n "$PROXY" ]; then
    (umask 077 && printf 'HTTPS_PROXY=%s\n' "$PROXY" >"$ENV_FILE")
    export HTTPS_PROXY="$PROXY"
  fi
  cat >"$UNIT" <<UNIT_END
[Unit]
Description=Fivo Gateway: connects this site's integration engines to Fivo. Dials out only.
After=network-online.target
Wants=network-online.target

[Service]
User=$NAME
Group=$NAME
EnvironmentFile=-$ENV_FILE
ExecStart=$node_path $PROGRAM/fivo-gateway.cjs run
Restart=always
RestartSec=10
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadWritePaths=$STATE

[Install]
WantedBy=multi-user.target
UNIT_END
  # The updater: the gateway stays unprivileged and only leaves a request in its state
  # folder; these two units, as root, act on it (see update-runner.sh).
  cat >"$UPDATE_PATH_UNIT" <<UNIT_END
[Unit]
Description=Fivo Gateway: watches for an update request staged by the gateway

[Path]
PathChanged=$STATE/update/request.json
Unit=$NAME-update.service

[Install]
WantedBy=multi-user.target
UNIT_END
  cat >"$UPDATE_SERVICE_UNIT" <<UNIT_END
[Unit]
Description=Fivo Gateway: installs a staged update and rolls back if the new version does not link

[Service]
Type=oneshot
User=root
ExecStart=/bin/sh $PROGRAM/$RUNNER
TimeoutStartSec=900
UNIT_END

  # 5. Enroll once, as the gateway's user, with the code on standard input.
  if [ -f "$STATE/identity.json" ]; then
    say 'Already enrolled: the enrollment in the state folder is kept.'
  else
    read_code
    if printf '%s\n' "$CODE" | as_gateway_user "$WRAPPER" enroll --url "$URL"; then
      CODE=''
    else
      CODE=''
      stop 'enrollment failed. The files are installed; run this again with a new code.'
    fi
  fi

  # 6. The service.
  systemctl daemon-reload
  systemctl enable "$NAME.service" >/dev/null
  systemctl restart "$NAME.service"
  say "The service $NAME is running ($VERSION)."
  if remote_update_off; then
    systemctl disable --now "$NAME-update.path" >/dev/null 2>&1 || true
    say 'Remote updates are off on this host: update by running a newer install.sh here.'
  else
    systemctl enable --now "$NAME-update.path" >/dev/null
    say 'Remote updates are on: Fivo can move this gateway to a newer release (--remote-update off refuses that).'
  fi
  say ''
  say 'fivo-gateway diagnose:'
  as_gateway_user "$WRAPPER" diagnose || {
    warn 'diagnose reported a problem (the lines marked FAIL above). The service stays installed.'
    exit 3
  }
}

[ "$(id -u)" -eq 0 ] || stop 'run this as root (sudo sh install.sh ...).'

if [ "$UNINSTALL" -eq 1 ]; then
  uninstall
  exit 0
fi
[ "$REMOVE_STATE" -eq 0 ] || stop '--remove-state goes with --uninstall.'

case "$VERSION" in
  gateway-v[0-9]*.[0-9]*.[0-9]*) ;;
  '') stop '--version is needed, such as --version gateway-v1.2.3.' ;;
  *) stop '--version looks like gateway-v1.2.3.' ;;
esac
case "$VERSION" in *[!a-z0-9.-]*) stop '--version looks like gateway-v1.2.3.' ;; esac
case "$URL" in
  https://*) ;;
  *) stop '--url is an https address, such as https://gw.fivo.io.' ;;
esac
case "$PROXY" in
  '' | http://*) ;;
  *) stop '--proxy is an http://host:port address.' ;;
esac
case "$REMOTE_UPDATE" in
  '' | on | off) ;;
  *) stop '--remote-update is on or off.' ;;
esac
[ -z "$TEST_ROOT" ] || [ -n "$FROM" ] || stop '--test-root is for tests and needs --from.'

PINNED=1
is_sha256 "$CJS_SHA256" || PINNED=0
is_sha256 "$RUNNER_SHA256" || PINNED=0
case "$IMAGE_DIGEST" in
  sha256:*) is_sha256 "${IMAGE_DIGEST#sha256:}" || PINNED=0 ;;
  *) PINNED=0 ;;
esac
if [ "$PINNED" -eq 1 ]; then
  if [ "$VERSION" != "$RELEASE_VERSION" ]; then
    stop "this script installs $RELEASE_VERSION only. For $VERSION use that release's own install.sh."
  fi
elif [ -n "$FROM" ] && [ "$ALLOW_UNPINNED" -eq 1 ]; then
  warn '=============================================================================='
  warn ' UNPINNED INSTALL: this script holds no release hashes, so NOTHING is checked.'
  warn ' This is for tests only. Never install a real gateway this way.'
  warn '=============================================================================='
else
  stop 'this copy holds no release hashes (it is the source file, not a release). Use the install.sh of a release.'
fi

# Docker when it is there, unless this host already runs the gateway as a systemd service:
# an upgrade (by hand or by the updater) stays on the path the gateway was installed on.
if [ -z "$FROM" ] && has docker && [ ! -f "$UNIT" ]; then
  install_docker
else
  install_systemd
fi

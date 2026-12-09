#!/bin/sh
# Installs, upgrades or removes the Fivo gateway on Linux.
#
# Run it as root with the one line Linkworks sends. That line downloads this script from the
# release, compares its SHA-256 with the hash Linkworks sent separately, and only then runs it:
#
#   sh install.sh --version gateway-v1.2.3 [--url https://gw.fivo.io] [--proxy http://host:port]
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
# --from <dir> uses a fivo-gateway-linux-x64.cjs already in <dir> instead of downloading
# (offline installs; always the systemd path). The same hash is checked.
#
# The enrollment code is never an argument, is never written to a file or a log, and is
# cleared afterwards. Run again with a newer --version (and that version's script) to
# upgrade in place; the state is kept.
set -eu

# --- Filled in by the release workflow (apps/gateway/release/pin-installers.mjs). ---
# In the source tree these are placeholders, and the script refuses to run.
RELEASE_VERSION='@@VERSION@@'
CJS_SHA256='@@SHA256_LINUX_CJS@@'
IMAGE_DIGEST='@@IMAGE_DIGEST@@'
# --- End of the release block. ---

RELEASE_BASE='https://github.com/robleo50/fivo-gateway/releases/download'
IMAGE_NAME='ghcr.io/robleo50/fivo-gateway'
BUNDLE='fivo-gateway-linux-x64.cjs'
NAME='fivo-gateway'
STATE='/var/lib/fivo-gateway'
PROGRAM='/opt/fivo-gateway'
UNIT='/etc/systemd/system/fivo-gateway.service'
ENV_FILE='/etc/fivo-gateway.env'
WRAPPER='/usr/local/bin/fivo-gateway'

VERSION=''
URL='https://gw.fivo.io'
PROXY=''
FROM=''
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
    --allow-unpinned) ALLOW_UNPINNED=1; shift ;;
    --uninstall) UNINSTALL=1; shift ;;
    --remove-state) REMOVE_STATE=1; shift ;;
    -h | --help) sed -n '2,24p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) stop "unknown argument: $1 (see --help)." ;;
  esac
done

is_sha256() {
  [ "${#1}" -eq 64 ] || return 1
  case "$1" in *[!0-9a-f]*) return 1 ;; esac
  return 0
}

has() { command -v "$1" >/dev/null 2>&1; }

# The state volume or folder is removed only with --remove-state.
uninstall() {
  found=0
  if has docker && docker container inspect "$NAME" >/dev/null 2>&1; then
    docker rm -f "$NAME" >/dev/null
    say "Removed the container $NAME."
    found=1
  fi
  if [ -f "$UNIT" ]; then
    systemctl disable --now "$NAME.service" >/dev/null 2>&1 || true
    rm -f "$UNIT"
    systemctl daemon-reload || true
    say "Removed the service $NAME."
    found=1
  fi
  if [ -f "$PROGRAM/fivo-gateway.cjs" ]; then rm -rf "$PROGRAM"; fi
  rm -f "$WRAPPER" "$ENV_FILE"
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

install_systemd() {
  # 1. The bundle, in one folder: a new temporary one, or --from.
  if [ -n "$FROM" ]; then
    [ -d "$FROM" ] || stop "--from: no such folder: $FROM"
    source_dir=$FROM
  else
    TEMP=$(mktemp -d)
    source_dir=$TEMP
    has curl || stop 'curl is needed to download the gateway.'
    say "Downloading $BUNDLE ..."
    if [ -n "$PROXY" ]; then
      curl -fsSL --proto '=https' --tlsv1.2 --proxy "$PROXY" -o "$TEMP/$BUNDLE" "$RELEASE_BASE/$VERSION/$BUNDLE" ||
        stop "could not download $BUNDLE of $VERSION from GitHub. Nothing was installed."
    else
      curl -fsSL --proto '=https' --tlsv1.2 -o "$TEMP/$BUNDLE" "$RELEASE_BASE/$VERSION/$BUNDLE" ||
        stop "could not download $BUNDLE of $VERSION from GitHub. Nothing was installed."
    fi
  fi
  [ -f "$source_dir/$BUNDLE" ] || stop "missing $BUNDLE. Nothing was installed."

  # 2. Check it before anything is installed.
  if [ "$PINNED" -eq 1 ]; then
    actual=$(sha256_of "$source_dir/$BUNDLE")
    if [ "$actual" != "$CJS_SHA256" ]; then
      stop "SHA-256 mismatch for $BUNDLE: expected $CJS_SHA256, got $actual. Nothing was installed."
    fi
    say "Checked: the SHA-256 of $BUNDLE matches $RELEASE_VERSION."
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
  install -d -m 0700 -o "$NAME" -g "$NAME" "$STATE"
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

PINNED=1
is_sha256 "$CJS_SHA256" || PINNED=0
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

if [ -z "$FROM" ] && has docker; then
  install_docker
else
  install_systemd
fi

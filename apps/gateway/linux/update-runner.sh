#!/bin/sh
# The privileged half of a remote update of the Fivo gateway (systemd installs).
#
# It is installed by install.sh as /opt/fivo-gateway/update-runner.sh and started, as root,
# by fivo-gateway-update.service when fivo-gateway-update.path sees
# /var/lib/fivo-gateway/update/request.json change. Nobody runs this by hand.
#
# The rule: root trusts nothing the gateway's user can write. The gateway runs unprivileged
# and owns its state folder, so the request is only a wish, "update to version X". Everything
# else is decided here, from places only root can write and from the release itself:
#
#   /etc/fivo-gateway/remote_update   the host's switch (the customer's veto)
#   /etc/fivo-gateway/proxy           the proxy for downloads, if any
#   /opt/fivo-gateway/VERSION         the installed version
#   https://github.com/robleo50/fivo-gateway/releases/download/<version>/{install.sh,SHA256SUMS}
#
# What it does:
#   1. Reads request.json as the gateway's user, at most 1 KB, and takes it only when it is
#      exactly one line of the fixed form {version, installer, sha256, requested_at}. No
#      file: nothing to do.
#   2. Stops when the root-owned switch says off (or is missing), or when the state folder's
#      old switch says off. The state folder can only add an "off", never an "on".
#   3. Requires the version to be strictly newer than /opt/fivo-gateway/VERSION.
#   4. Downloads that release's install.sh and SHA256SUMS itself, over https, into a folder
#      only root can reach. The installer the gateway staged in its state folder is never
#      read. The downloaded install.sh must have the SHA-256 that SHA256SUMS lists for it,
#      and the request must name the same hash (a consistency check, not a source of trust).
#   5. Copies /opt/fivo-gateway to /opt/fivo-gateway.prev (with the unit and the wrapper).
#   6. Runs the downloaded installer in upgrade mode, with nothing on standard input: the
#      gateway is already enrolled. The installer checks the bundle's own hash.
#   7. Waits up to 180 s for the service to be active, on the new version, with its link to
#      Fivo up. If that does not happen: puts .prev back and restarts the service.
#   8. Writes update/outcome.json {version, outcome: succeeded|rolled_back|failed, at} and
#      removes request.json and the staged installer, both as the gateway's user, so root
#      never writes through a path that user controls. Its own log is
#      /var/log/fivo-gateway-update.log.
#
#   update-runner.sh [--test-root <folder> [--from <folder>]] [--wait <seconds>]
# The arguments are for tests only: the unit starts this file without any. --from is taken
# only with --test-root and stands in for the release: <folder>/<version>/<file>.
set -eu

# One function, called on the last line: the shell has read the whole file before anything
# runs, so the installer may replace this file while it is running.
main() {
  root=''
  from=''
  wait_seconds=180
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --test-root) root=$2; shift 2 ;;
      --from) from=$2; shift 2 ;;
      --wait) wait_seconds=$2; shift 2 ;;
      *) echo "update-runner.sh: unknown argument: $1" >&2; exit 2 ;;
    esac
  done
  if [ -n "$from" ] && [ -z "$root" ]; then
    echo 'update-runner.sh: --from is for tests and needs --test-root.' >&2
    exit 2
  fi

  NAME='fivo-gateway'
  RELEASE_BASE='https://github.com/robleo50/fivo-gateway/releases/download'
  MAX_BYTES=1048576
  STATE="$root/var/lib/fivo-gateway"
  PROGRAM="$root/opt/fivo-gateway"
  PREVIOUS="$root/opt/fivo-gateway.prev"
  ETC="$root/etc/fivo-gateway"
  UNIT="$root/etc/systemd/system/fivo-gateway.service"
  WRAPPER="$root/usr/local/bin/fivo-gateway"
  UPDATE="$STATE/update"
  REQUEST="$UPDATE/request.json"
  OUTCOME="$UPDATE/outcome.json"
  LOG="$root/var/log/fivo-gateway-update.log"
  VERSION_FORM='gateway-v[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}'
  TEMP=''
  version=''

  say() { printf '%s\n' "$*"; }
  # Everything that touches the state folder runs as the user who owns it: a link planted
  # there then leads only to what that user could reach anyway.
  as_owner() {
    if [ -n "$root" ]; then
      "$@"
    else
      runuser -u "$NAME" -- "$@"
    fi
  }
  # Either way: the request and whatever the gateway staged are gone when this ends.
  # shellcheck disable=SC2329  # called by the EXIT trap
  finish() {
    as_owner rm -f "$REQUEST" "$UPDATE/install.sh" 2>/dev/null || true
    if [ -n "$TEMP" ] && [ -d "$TEMP" ]; then rm -rf "$TEMP"; fi
  }
  trap finish EXIT
  trap 'exit 130' INT TERM

  # {version, outcome, at}: at is epoch milliseconds, as everywhere on the link.
  outcome() {
    # shellcheck disable=SC2016  # $1 is for the inner shell, which gets the path as its argument
    printf '{"version":"%s","outcome":"%s","at":%s000}\n' "$version" "$1" "$(date +%s)" |
      as_owner sh -c 'umask 022 && cat >"$1.tmp" && mv -f "$1.tmp" "$1"' sh "$OUTCOME" ||
      say 'update-runner: the outcome could not be written into the state folder.' >&2
    say "update-runner: $version: $1"
  }
  give_up() {
    say "update-runner: $*" >&2
    if [ -n "$version" ]; then outcome failed; fi
    exit 1
  }
  sha256_of() {
    if command -v sha256sum >/dev/null 2>&1; then
      sha256sum "$1" | cut -d ' ' -f 1
    else
      shasum -a 256 "$1" | cut -d ' ' -f 1
    fi
  }
  is_sha256() {
    [ "${#1}" -eq 64 ] || return 1
    case "$1" in *[!0-9a-f]*) return 1 ;; esac
    return 0
  }
  # One number of a version, without leading zeros (08 is not octal here).
  number() {
    n=$(printf '%s' "$1" | sed 's/^0*//')
    printf '%s' "${n:-0}"
  }
  # True when gateway-vA.B.C ($1) is strictly newer than gateway-vX.Y.Z ($2).
  newer() {
    a=${1#gateway-v}
    b=${2#gateway-v}
    for _ in 1 2 3; do
      x=$(number "${a%%.*}")
      y=$(number "${b%%.*}")
      if [ "$x" -gt "$y" ]; then return 0; fi
      if [ "$x" -lt "$y" ]; then return 1; fi
      a=${a#*.}
      b=${b#*.}
    done
    return 1
  }
  # The first line of a file, without blanks, in lower case. Empty when there is none.
  word_of() {
    if [ -f "$1" ]; then head -n 1 "$1" | tr -d ' \t\r\n' | tr '[:upper:]' '[:lower:]'; fi
  }
  # One file of the release into the root-only folder. Nothing in the state folder, and
  # nothing in root's own curl settings, changes where it comes from.
  fetch() {
    if [ -n "$from" ]; then
      cp "$from/$version/$1" "$TEMP/$1" 2>/dev/null
      return
    fi
    proxy=''
    if [ -f "$ETC/proxy" ]; then proxy=$(head -n 1 "$ETC/proxy" | tr -d ' \t\r\n'); fi
    case "$proxy" in
      '') set -- "$1" ;;
      http://*) set -- "$1" --proxy "$proxy" ;;
      *) return 1 ;;
    esac
    name=$1
    shift
    curl -q -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 --max-filesize "$MAX_BYTES" \
      --max-time 120 "$@" -o "$TEMP/$name" "$RELEASE_BASE/$version/$name"
  }
  gateway() {
    # The gateway's own CLI, as its own user.
    as_owner "$WRAPPER" "$@"
  }
  # True when the service is active, reports the wanted version and its link is up.
  healthy() {
    systemctl is-active --quiet "$NAME.service" || return 1
    status=$(gateway status --json 2>/dev/null) || return 1
    case "$status" in *"\"version\":\"${version#gateway-v}\""*) ;; *) return 1 ;; esac
    case "$status" in *'"link":{"state":"up"'*) ;; *) return 1 ;; esac
    return 0
  }

  # 1. The request: read once, as its owner, into a place only root can reach.
  if [ -z "$root" ] && ! command -v runuser >/dev/null 2>&1; then
    say 'update-runner: runuser is not on this machine (it comes with util-linux).' >&2
    exit 1
  fi
  if ! as_owner test -e "$REQUEST" && ! as_owner test -L "$REQUEST"; then exit 0; fi
  TEMP=$(mktemp -d)
  chmod 0700 "$TEMP"
  if as_owner test -L "$REQUEST" || ! as_owner test -f "$REQUEST"; then
    say 'update-runner: the request is not a plain file.' >&2
    exit 1
  fi
  as_owner head -c 1024 "$REQUEST" >"$TEMP/request.json" 2>/dev/null || true
  form="^\\{\"version\":\"$VERSION_FORM\",\"installer\":\"install\\.sh\",\"sha256\":\"[0-9a-f]{64}\",\"requested_at\":[0-9]{1,16}\\}\$"
  if [ "$(wc -l <"$TEMP/request.json" | tr -d ' ')" -gt 1 ] || ! grep -Eq "$form" "$TEMP/request.json"; then
    say 'update-runner: the request is not in its form; nothing was done.' >&2
    exit 1
  fi
  version=$(sed -n 's/^{"version":"\([^"]*\)".*/\1/p' "$TEMP/request.json")
  asked=$(sed -n 's/.*"sha256":"\([0-9a-f]*\)".*/\1/p' "$TEMP/request.json")

  # 2. The host's switch. Root's file decides; the state folder can only add an "off".
  switch=$(word_of "$ETC/remote_update")
  [ "$switch" = 'allowed' ] || give_up 'remote updates are switched off on this host.'
  if [ "$(as_owner cat "$STATE/remote_update" 2>/dev/null | head -n 1 | tr -d ' \t\r\n' | tr '[:upper:]' '[:lower:]')" = 'off' ]; then
    give_up 'remote updates are switched off on this host.'
  fi

  # 3. Strictly newer than what root installed.
  [ -d "$PROGRAM" ] || give_up "no gateway in $PROGRAM."
  installed=$(word_of "$PROGRAM/VERSION")
  printf '%s\n' "$installed" | grep -Eqx "$VERSION_FORM" ||
    give_up "the installed version is not recorded in $PROGRAM/VERSION."
  newer "$version" "$installed" || give_up "$version is not newer than the installed $installed."

  # 4. The installer and the release's own list of hashes, downloaded here.
  fetch install.sh || give_up "could not download install.sh of $version."
  fetch SHA256SUMS || give_up "could not download SHA256SUMS of $version."
  actual=$(sha256_of "$TEMP/install.sh")
  listed=$(sed -n 's/^\([0-9a-f]\{64\}\) [ *]install\.sh$/\1/p' "$TEMP/SHA256SUMS")
  is_sha256 "$listed" || give_up "SHA256SUMS of $version does not list install.sh exactly once."
  if [ "$actual" != "$listed" ]; then
    give_up "SHA-256 mismatch: SHA256SUMS of $version lists $listed for install.sh, the download has $actual."
  fi
  if [ "$actual" != "$asked" ]; then
    give_up "SHA-256 mismatch: the request names $asked, install.sh of $version has $actual."
  fi

  # 5. The version that runs now, kept.
  rm -rf "$PREVIOUS"
  cp -a "$PROGRAM" "$PREVIOUS"
  if [ -f "$UNIT" ]; then cp -a "$UNIT" "$PREVIOUS/.unit"; fi
  if [ -f "$WRAPPER" ]; then cp -a "$WRAPPER" "$PREVIOUS/.wrapper"; fi

  # 6. The installer, in upgrade mode. Its exit code is not the verdict: step 7 is.
  say "update-runner: installing $version ..."
  mkdir -p "$(dirname "$LOG")"
  code=0
  if [ -n "$root" ]; then
    sh "$TEMP/install.sh" --version "$version" --test-root "$root" </dev/null >"$LOG" 2>&1 || code=$?
  else
    sh "$TEMP/install.sh" --version "$version" </dev/null >"$LOG" 2>&1 || code=$?
  fi
  say "update-runner: the installer ended with exit code $code."

  # 7. Active, on the new version, link up: within the wait.
  waited=0
  while :; do
    if healthy; then
      outcome succeeded
      exit 0
    fi
    [ "$waited" -lt "$wait_seconds" ] || break
    sleep 5
    waited=$((waited + 5))
  done

  # Back to the version that ran before.
  say "update-runner: $version did not link within $wait_seconds s; putting the previous version back."
  rm -rf "$PROGRAM"
  cp -a "$PREVIOUS" "$PROGRAM"
  if [ -f "$PROGRAM/.unit" ]; then mv -f "$PROGRAM/.unit" "$UNIT"; fi
  if [ -f "$PROGRAM/.wrapper" ]; then mv -f "$PROGRAM/.wrapper" "$WRAPPER"; fi
  outcome rolled_back
  systemctl daemon-reload || true
  systemctl restart "$NAME.service" || give_up 'the previous version could not be started.'
  exit 1
}

main "$@"

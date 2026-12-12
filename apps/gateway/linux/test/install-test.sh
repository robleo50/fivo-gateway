#!/bin/sh
# Tests of install.sh that install nothing: "id", "node" and everything that would change the
# machine are stand-ins on the PATH that only write a line to a log.
#
#   sh apps/gateway/linux/test/install-test.sh [path to install.sh]
#
# 1. A source file (no release hashes) refuses to run.
# 2. Pinned, with the right file: the hash check passes (the positive control) and the run
#    stops later, at the Node check.
# 3. Pinned, with one byte changed: refused at the hash check, before anything else ran.
# 4. The update runner is hash-checked like the bundle (M8f).
# 5. A whole systemd install into a test folder: the install kind, the update switch
#    (--remote-update off|on, and kept by an upgrade), the updater's files and units.
# 6. update-runner.sh in a test folder: no request, a wrong hash, the switch off, an update
#    that links (succeeded) and one that does not (the previous version is put back).
# 7. --uninstall runs `fivo-gateway goodbye` before anything is stopped or deleted (M12 C),
#    for the systemd and the container kind, and goes on when it fails.
set -eu

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
installer=${1:-$here/../install.sh}
pin="$here/../../release/pin-installers.mjs"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
failures=0

fail() {
  printf 'FAIL: %s\n' "$*"
  failures=$((failures + 1))
}
pass() { printf 'ok: %s\n' "$*"; }

# Made-up release files.
mkdir "$work/assets" "$work/bin" "$work/pinned" "$work/source"
for name in fivo-gateway-windows-x64.exe fivo-gateway-service.exe fivo-gateway-service.xml fivo-gateway-linux-x64.cjs update-runner.ps1; do
  printf 'made-up content of %s\n' "$name" >"$work/assets/$name"
done

# The real runner: section 6 runs the installed copy.
cp "$here/../update-runner.sh" "$work/assets/update-runner.sh"

# Stand-ins. "id -u" says root; "node" is too old, so a run that passes the check stops there.
for name in systemctl useradd userdel install runuser docker curl; do
  printf '#!/bin/sh\necho "%s $*" >>"%s/calls.log"\nexit 0\n' "$name" "$work" >"$work/bin/$name"
done
printf '#!/bin/sh\necho "node $*" >>"%s/calls.log"\necho v20.0.0\n' "$work" >"$work/bin/node"
# shellcheck disable=SC2016
printf '#!/bin/sh\nif [ "${1:-}" = "-u" ]; then echo 0; else exit 1; fi\n' >"$work/bin/id"
chmod +x "$work"/bin/*

# The pinned copy is made from the installer under test, as the release workflow makes it.
cp "$installer" "$work/source/install.sh"
mkdir -p "$work/tree/release" "$work/tree/linux" "$work/tree/windows"
cp "$pin" "$work/tree/release/"
cp "$installer" "$work/tree/linux/install.sh"
cp "$here/../../windows/install.ps1" "$work/tree/windows/install.ps1"
node "$work/tree/release/pin-installers.mjs" --assets "$work/assets" --version gateway-v0.0.1 \
  --image-digest "sha256:$(printf '%064d' 0)" --out "$work/pinned" >/dev/null

run() {
  # $1: the script; the rest: its arguments. Output and exit code are kept.
  script=$1
  shift
  : >"$work/calls.log"
  code=0
  PATH="$work/bin:$PATH" sh "$script" "$@" >"$work/out.txt" 2>&1 </dev/null || code=$?
}

# 1. The source file refuses.
run "$work/source/install.sh" --version gateway-v0.0.1 --from "$work/assets"
if [ "$code" -ne 0 ] && grep -q 'holds no release hashes' "$work/out.txt"; then
  pass 'a source file without release hashes refuses to run'
else
  fail "a source file without release hashes ran (exit $code)"
fi

# 2. Positive control: the right file gets past the hash check.
run "$work/pinned/install.sh" --version gateway-v0.0.1 --from "$work/assets"
if grep -q '^Checked: the SHA-256' "$work/out.txt" && grep -q 'Node 26 is needed' "$work/out.txt" && [ "$code" -ne 0 ]; then
  pass 'the right hash gets past the check (and stops at the Node check)'
else
  fail "the right hash did not get past the check (exit $code): $(cat "$work/out.txt")"
fi

# 3. One byte more: refused before anything else ran.
printf 'x' >>"$work/assets/fivo-gateway-linux-x64.cjs"
run "$work/pinned/install.sh" --version gateway-v0.0.1 --from "$work/assets"
printf 'refusal output: %s\n' "$(cat "$work/out.txt")"
if [ "$code" -ne 0 ] && grep -q 'SHA-256 mismatch for fivo-gateway-linux-x64.cjs' "$work/out.txt" && [ ! -s "$work/calls.log" ]; then
  pass 'a wrong hash is refused before anything is installed'
else
  fail "install.sh went on with a wrong hash: exit $code, calls: $(tr '\n' ';' <"$work/calls.log")"
fi

# A pinned script installs its own version only.
run "$work/pinned/install.sh" --version gateway-v9.9.9 --from "$work/assets"
if [ "$code" -ne 0 ] && grep -q 'installs gateway-v0.0.1 only' "$work/out.txt"; then
  pass 'a pinned script refuses another version'
else
  fail "a pinned script took another version (exit $code)"
fi

# 4. The update runner is checked like the bundle: one byte more is refused.
# (assets was changed in section 3, so this uses a clean folder.)
mkdir "$work/clean"
printf 'made-up content of %s\n' fivo-gateway-linux-x64.cjs >"$work/clean/fivo-gateway-linux-x64.cjs"
cp "$here/../update-runner.sh" "$work/clean/update-runner.sh"
printf 'x' >>"$work/clean/update-runner.sh"
run "$work/pinned/install.sh" --version gateway-v0.0.1 --from "$work/clean"
if [ "$code" -ne 0 ] && grep -q 'SHA-256 mismatch for update-runner.sh' "$work/out.txt" && [ ! -s "$work/calls.log" ]; then
  pass 'a changed update-runner.sh is refused before anything is installed'
else
  fail "install.sh went on with a changed update-runner.sh: exit $code: $(cat "$work/out.txt")"
fi
cp "$here/../update-runner.sh" "$work/clean/update-runner.sh"

# 5. A whole systemd install into a test folder. "node" is new enough here, "install" copies
# for real (without owners), and the gateway is already enrolled, so no code is read.
root="$work/root"
state="$root/var/lib/fivo-gateway"
mkdir -p "$root/etc/systemd/system" "$root/usr/local/bin" "$root/opt" "$state"
printf '{}\n' >"$state/identity.json"
mkdir "$work/bin26"
cp "$work"/bin/* "$work/bin26/"
rm -f "$work/bin26/docker"
# shellcheck disable=SC2016
printf '#!/bin/sh\nif [ "${1:-}" = "--version" ]; then echo v26.1.0; fi\n' >"$work/bin26/node"
cat >"$work/bin26/install" <<'STUB'
#!/bin/sh
# install, without owners: "-d <dir>" makes the folder, otherwise copies <from> <to>.
dir=0
mode=''
while [ "$#" -gt 0 ]; do
  case "$1" in
    -d) dir=1; shift ;;
    -m) mode=$2; shift 2 ;;
    -o | -g) shift 2 ;;
    *) break ;;
  esac
done
if [ "$dir" -eq 1 ]; then mkdir -p "$1"; else cp "$1" "$2"; if [ -n "$mode" ]; then chmod "$mode" "$2"; fi; fi
STUB
chmod +x "$work/bin26"/*
run26() {
  : >"$work/calls.log"
  code=0
  PATH="$work/bin26:$PATH" sh "$work/pinned/install.sh" --version gateway-v0.0.1 --from "$work/clean" --test-root "$root" "$@" >"$work/out.txt" 2>&1 </dev/null || code=$?
}
switch="$root/etc/fivo-gateway/remote_update"
run26
if [ "$code" -eq 0 ] && [ "$(cat "$state/install_kind")" = 'systemd' ] && [ "$(cat "$switch")" = 'allowed' ] &&
  [ ! -e "$state/remote_update" ] && [ "$(cat "$root/opt/fivo-gateway/VERSION")" = 'gateway-v0.0.1' ] &&
  [ ! -e "$root/etc/fivo-gateway/proxy" ] &&
  [ -x "$root/opt/fivo-gateway/update-runner.sh" ] && [ -d "$state/update" ] &&
  grep -q "^PathChanged=$state/update/request.json\$" "$root/etc/systemd/system/fivo-gateway-update.path" &&
  grep -q "^ExecStart=/bin/sh $root/opt/fivo-gateway/update-runner.sh\$" "$root/etc/systemd/system/fivo-gateway-update.service" &&
  grep -q '^User=root$' "$root/etc/systemd/system/fivo-gateway-update.service" &&
  grep -q '^systemctl enable --now fivo-gateway-update.path$' "$work/calls.log" &&
  grep -q 'Already enrolled' "$work/out.txt"; then
  pass 'a systemd install writes install_kind, the root-owned switch and VERSION, the update runner and its two units, and enables the path unit'
else
  fail "the systemd install did not leave the updater in place (exit $code): $(cat "$work/out.txt"); calls: $(tr '\n' ';' <"$work/calls.log")"
fi
run26 --proxy http://proxy.example:3128
if [ "$code" -eq 0 ] && [ "$(cat "$root/etc/fivo-gateway/proxy")" = 'http://proxy.example:3128' ]; then
  pass '--proxy is also written where only root writes, for the update runner'
else
  fail "--proxy was not written for the runner (exit $code): $(cat "$work/out.txt")"
fi
rm -f "$root/etc/fivo-gateway.env"
run26
if [ "$code" -eq 0 ] && [ ! -e "$root/etc/fivo-gateway/proxy" ]; then
  pass 'without a proxy the runner has none either'
else
  fail "a proxy file was left behind (exit $code)"
fi
run26 --remote-update off
if [ "$code" -eq 0 ] && [ "$(cat "$switch")" = 'off' ] &&
  grep -q '^systemctl disable --now fivo-gateway-update.path$' "$work/calls.log" &&
  ! grep -q 'enable --now fivo-gateway-update.path' "$work/calls.log" &&
  grep -q 'Remote updates are off' "$work/out.txt"; then
  pass '--remote-update off writes the switch and leaves the path unit disabled'
else
  fail "--remote-update off was not applied (exit $code): $(cat "$work/out.txt")"
fi
run26
if [ "$code" -eq 0 ] && [ "$(cat "$switch")" = 'off' ] && grep -q '^systemctl disable --now fivo-gateway-update.path$' "$work/calls.log"; then
  pass 'an upgrade without the argument keeps the switch off'
else
  fail "an upgrade lost the switch (exit $code)"
fi
# The state folder cannot turn the switch on: whatever it says, root's "off" stays.
printf 'on\n' >"$state/remote_update"
run26
if [ "$code" -eq 0 ] && [ "$(cat "$switch")" = 'off' ] && [ ! -e "$state/remote_update" ]; then
  pass 'a state-folder switch saying "on" does not turn the root-owned switch on'
else
  fail "the state folder turned the switch on (exit $code)"
fi
: >"$work/calls.log"
code=0
PATH="$work/bin26:$PATH" remote_update=off sh "$work/pinned/install.sh" --version gateway-v0.0.1 --from "$work/clean" --test-root "$root" --remote-update on >"$work/out.txt" 2>&1 </dev/null || code=$?
if [ "$code" -eq 0 ] && [ "$(cat "$switch")" = 'allowed' ] && grep -q '^systemctl enable --now fivo-gateway-update.path$' "$work/calls.log"; then
  pass '--remote-update on turns the switch on (the argument wins over the environment)'
else
  fail "--remote-update on was not applied (exit $code): $(cat "$work/out.txt")"
fi
# An install from before the root-owned switch: "off" in the state folder is carried over.
rm -f "$switch"
printf 'off\n' >"$state/remote_update"
run26
if [ "$code" -eq 0 ] && [ "$(cat "$switch")" = 'off' ] && [ ! -e "$state/remote_update" ]; then
  pass 'an "off" in the old state-folder place is carried over to the root-owned switch'
else
  fail "the old switch was lost (exit $code)"
fi
run26 --remote-update on
code=0
PATH="$work/bin26:$PATH" remote_update=off sh "$work/pinned/install.sh" --version gateway-v0.0.1 --from "$work/clean" --test-root "$root" >"$work/out.txt" 2>&1 </dev/null || code=$?
if [ "$code" -eq 0 ] && [ "$(cat "$switch")" = 'off' ]; then
  pass 'remote_update=off in the environment writes the switch'
else
  fail "remote_update=off in the environment was not applied (exit $code)"
fi
run26 --remote-update maybe
if [ "$code" -ne 0 ] && grep -q 'remote-update is on or off' "$work/out.txt"; then
  pass '--remote-update takes on or off only'
else
  fail "--remote-update maybe was taken (exit $code)"
fi
run26 --remote-update on

# 6. update-runner.sh, the installed copy, in the test folder. The gateway's CLI is a
# stand-in that prints the status file. The "release" is a folder (--from): the runner
# takes install.sh and SHA256SUMS from there and never from the state folder.
runner="$root/opt/fivo-gateway/update-runner.sh"
release="$work/release"
ran="$work/tampered-ran.txt"
log="$root/var/log/fivo-gateway-update.log"
printf '#!/bin/sh\ncat "%s/status.json"\n' "$root" >"$root/usr/local/bin/fivo-gateway"
chmod +x "$root/usr/local/bin/fivo-gateway"
printf '{"version":"0.0.1","gateway_id":"gw","link":{"state":"up","transport":"websocket"}}\n' >"$root/status.json"
printf 'the version that ran before\n' >"$root/opt/fivo-gateway/fivo-gateway.cjs"
hash_of() { sha256sum "$1" | cut -d ' ' -f 1; }
publish() {
  # $1: the version, $2: the body of its install.sh, $3: the hash SHA256SUMS lists for it
  # (default: the real one).
  mkdir -p "$release/$1"
  printf '%s\n' "$2" >"$release/$1/install.sh"
  printf '%s  fivo-gateway-linux-x64.cjs\n%s  install.sh\n%s  install.ps1\n' "$(printf '%064d' 1)" "${3:-$(hash_of "$release/$1/install.sh")}" "$(printf '%064d' 2)" >"$release/$1/SHA256SUMS"
}
ask() {
  # $1: the version, $2: the hash in the request (default: that of the released install.sh).
  # What the gateway staged is always a file that must never run.
  printf '#!/bin/sh\nprintf ran >"%s"\n' "$ran" >"$state/update/install.sh"
  printf '{"version":"%s","installer":"install.sh","sha256":"%s","requested_at":1}\n' "$1" "${2:-$(hash_of "$release/$1/install.sh")}" >"$state/update/request.json"
}
run_runner() {
  : >"$work/calls.log"
  rm -f "$state/update/outcome.json"
  code=0
  PATH="$work/bin26:$PATH" sh "$runner" --test-root "$root" --from "$release" --wait 0 >"$work/out.txt" 2>&1 </dev/null || code=$?
}
outcome_is() { grep -q "^{\"version\":\"$1\",\"outcome\":\"$2\",\"at\":[0-9]*000}\$" "$state/update/outcome.json"; }
gone() { [ ! -e "$state/update/request.json" ] && [ ! -e "$state/update/install.sh" ]; }
untouched() {
  [ "$(cat "$root/opt/fivo-gateway/fivo-gateway.cjs")" = 'the version that ran before' ] &&
    [ ! -e "$root/opt/fivo-gateway.prev" ] && [ ! -e "$ran" ]
}
# shellcheck disable=SC2016
good_installer='#!/bin/sh
root=$4
printf "the new version\n" >"$root/opt/fivo-gateway/fivo-gateway.cjs"
printf "{\"version\":\"0.0.2\",\"gateway_id\":\"gw\",\"link\":{\"state\":\"up\",\"transport\":\"websocket\"}}\n" >"$root/status.json"
echo "installer ran with: $*"'
# shellcheck disable=SC2016
bad_installer='#!/bin/sh
root=$4
printf "a version that never links\n" >"$root/opt/fivo-gateway/fivo-gateway.cjs"
exit 3'
publish gateway-v0.0.2 "$good_installer"

run_runner
if [ "$code" -eq 0 ] && [ ! -s "$work/out.txt" ] && [ ! -e "$state/update/outcome.json" ]; then
  pass 'update-runner: no request, nothing to do'
else
  fail "update-runner did something without a request (exit $code): $(cat "$work/out.txt")"
fi

# The gateway's user replaces the staged installer and writes a request with that file's
# own hash: root does not read the staged file, and the request does not match the release.
ask gateway-v0.0.2
printf '{"version":"gateway-v0.0.2","installer":"install.sh","sha256":"%s","requested_at":1}\n' "$(hash_of "$state/update/install.sh")" >"$state/update/request.json"
run_runner
if [ "$code" -ne 0 ] && grep -q 'SHA-256 mismatch: the request names' "$work/out.txt" && outcome_is gateway-v0.0.2 failed && gone && untouched; then
  pass 'update-runner: a tampered staged installer with a matching request hash is never run (failed)'
else
  fail "update-runner trusted the state folder (exit $code): $(cat "$work/out.txt")"
fi

publish gateway-v0.0.2 "$good_installer" "$(printf '%064d' 0)"
ask gateway-v0.0.2
run_runner
if [ "$code" -ne 0 ] && grep -q 'SHA-256 mismatch: SHA256SUMS of gateway-v0.0.2 lists' "$work/out.txt" && outcome_is gateway-v0.0.2 failed && gone && untouched; then
  pass 'update-runner: an install.sh that SHA256SUMS does not list with its hash is not run (failed)'
else
  fail "update-runner ran an installer SHA256SUMS does not vouch for (exit $code): $(cat "$work/out.txt")"
fi
publish gateway-v0.0.2 "$good_installer"

for not_newer in gateway-v0.0.1 gateway-v0.0.0; do
  publish "$not_newer" "$good_installer"
  ask "$not_newer"
  run_runner
  if [ "$code" -ne 0 ] && grep -q "$not_newer is not newer than the installed gateway-v0.0.1" "$work/out.txt" && outcome_is "$not_newer" failed && gone && untouched; then
    pass "update-runner: a request for $not_newer, not newer than the installed version, runs nothing (failed)"
  else
    fail "update-runner took a request for $not_newer (exit $code): $(cat "$work/out.txt")"
  fi
done
printf 'whatever\n' >"$root/opt/fivo-gateway/VERSION"
ask gateway-v0.0.2
run_runner
if [ "$code" -ne 0 ] && grep -q 'the installed version is not recorded' "$work/out.txt" && outcome_is gateway-v0.0.2 failed && gone && untouched; then
  pass 'update-runner: an installed version that cannot be read runs nothing (failed)'
else
  fail "update-runner went on without an installed version (exit $code): $(cat "$work/out.txt")"
fi
printf 'gateway-v0.0.1\n' >"$root/opt/fivo-gateway/VERSION"

# The switch is root's file. The state folder saying "on" changes nothing.
printf 'off\n' >"$switch"
printf 'on\n' >"$state/remote_update"
ask gateway-v0.0.2
run_runner
if [ "$code" -ne 0 ] && grep -q 'switched off on this host' "$work/out.txt" && outcome_is gateway-v0.0.2 failed && gone && untouched; then
  pass 'update-runner: a state-folder switch set to "on" cannot override the root switch set to "off"'
else
  fail "update-runner let the state folder override the root switch (exit $code): $(cat "$work/out.txt")"
fi
rm -f "$switch" "$state/remote_update"
ask gateway-v0.0.2
run_runner
if [ "$code" -ne 0 ] && grep -q 'switched off on this host' "$work/out.txt" && gone && untouched; then
  pass 'update-runner: no root switch at all means off'
else
  fail "update-runner ran without a root switch (exit $code): $(cat "$work/out.txt")"
fi
printf 'allowed\n' >"$switch"
printf 'off\n' >"$state/remote_update"
ask gateway-v0.0.2
run_runner
if [ "$code" -ne 0 ] && grep -q 'switched off on this host' "$work/out.txt" && gone && untouched; then
  pass 'update-runner: "off" in the old state-folder place still stops it'
else
  fail "update-runner ignored the old switch (exit $code): $(cat "$work/out.txt")"
fi
rm -f "$state/remote_update"

# A request that is not exactly the one line the gateway writes is not taken at all.
for request in \
  '{"version":"gateway-v0.0.2","installer":"install.sh","sha256":"x","requested_at":1}' \
  '{"version":"gateway-v0.0.2; id","installer":"install.sh","sha256":"0000000000000000000000000000000000000000000000000000000000000000","requested_at":1}' \
  '{"version":"gateway-v0.0.2","installer":"other.sh","sha256":"0000000000000000000000000000000000000000000000000000000000000000","requested_at":1}' \
  '{"version":"gateway-v0.0.2","installer":"install.sh","sha256":"0000000000000000000000000000000000000000000000000000000000000000","requested_at":1,"from":"https://example.invalid/"}'; do
  ask gateway-v0.0.2
  printf '%s\n' "$request" >"$state/update/request.json"
  run_runner
  if [ "$code" -eq 0 ] || ! grep -q 'not in its form' "$work/out.txt" || [ -e "$state/update/outcome.json" ] || ! gone || ! untouched; then
    fail "update-runner took a request that is not in its form (exit $code): $request"
  fi
done
ask gateway-v0.0.2
printf '{"x":1}\n' >>"$state/update/request.json"
run_runner
if [ "$code" -ne 0 ] && grep -q 'not in its form' "$work/out.txt" && gone && untouched; then
  pass 'update-runner: a request that is not exactly in its form is not taken'
else
  fail "update-runner took a request of two lines (exit $code): $(cat "$work/out.txt")"
fi

ask gateway-v0.0.2
run_runner
if [ "$code" -eq 0 ] && outcome_is gateway-v0.0.2 succeeded && gone && [ ! -e "$ran" ] &&
  [ "$(cat "$root/opt/fivo-gateway/fivo-gateway.cjs")" = 'the new version' ] &&
  [ "$(cat "$root/opt/fivo-gateway.prev/fivo-gateway.cjs")" = 'the version that ran before' ] &&
  grep -q "installer ran with: --version gateway-v0.0.2 --test-root $root" "$log" &&
  ! grep -q 'systemctl restart' "$work/calls.log"; then
  pass 'update-runner: the release installer (never the staged one) runs and links: succeeded, the previous version is kept in .prev'
else
  fail "update-runner did not record a good update (exit $code): $(cat "$work/out.txt")"
fi

printf '{"version":"0.0.2","gateway_id":"gw","link":{"state":"up","transport":"websocket"}}\n' >"$root/status.json"
printf 'the version that ran before\n' >"$root/opt/fivo-gateway/fivo-gateway.cjs"
publish gateway-v0.0.3 "$bad_installer"
ask gateway-v0.0.3
run_runner
if [ "$code" -ne 0 ] && outcome_is gateway-v0.0.3 rolled_back && gone && [ ! -e "$ran" ] &&
  [ "$(cat "$root/opt/fivo-gateway/fivo-gateway.cjs")" = 'the version that ran before' ] &&
  [ "$(cat "$root/opt/fivo-gateway/VERSION")" = 'gateway-v0.0.1' ] &&
  [ -f "$root/etc/systemd/system/fivo-gateway.service" ] && [ -x "$root/usr/local/bin/fivo-gateway" ] &&
  [ ! -e "$root/opt/fivo-gateway/.unit" ] &&
  grep -q '^systemctl restart fivo-gateway.service$' "$work/calls.log"; then
  pass 'update-runner: the new version does not link: the previous version is put back and restarted (rolled_back)'
else
  fail "update-runner did not roll back (exit $code): $(cat "$work/out.txt"); outcome: $(cat "$state/update/outcome.json" 2>/dev/null)"
fi

# 7. --uninstall says goodbye first (M12 C): `fivo-gateway goodbye` runs before anything is
# stopped or deleted, and a goodbye that fails does not stop the uninstall. "runuser" and
# "docker" are stand-ins that log the call, say whether the identity was still there, and
# end as the file "$work/goodbye-exit" says. No gateway and no Fivo is involved.
TOLD='Fivo was told: this gateway is removed from its host. Revoke it on the Gateways page.'
NOT_TOLD='Fivo was not told; revoke the gateway on the Gateways page.'
cat >"$work/bin26/runuser" <<STUB
#!/bin/sh
echo "runuser \$*" >>"$work/calls.log"
case " \$* " in
  *" goodbye "*)
    if [ -f "$state/identity.json" ]; then echo 'identity present at goodbye' >>"$work/calls.log"; fi
    if [ "\$(cat "$work/goodbye-exit")" -ne 0 ]; then exit 1; fi
    echo "$TOLD"
    ;;
esac
exit 0
STUB
chmod +x "$work/bin26/runuser"
uninstall26() {
  : >"$work/calls.log"
  code=0
  PATH="$work/bin26:$PATH" sh "$work/pinned/install.sh" --uninstall --test-root "$root" "$@" >"$work/out.txt" 2>&1 </dev/null || code=$?
  printf -- '--- install.sh --uninstall %s (exit %s)\n%s\n--- calls\n%s\n' "$*" "$code" "$(cat "$work/out.txt")" "$(cat "$work/calls.log")"
}
# The line of the first call that matches $1 in calls.log, or 0.
at() { grep -n -- "$1" "$work/calls.log" | head -n 1 | cut -d : -f 1 | grep . || echo 0; }
before() { [ "$(at "$1")" -gt 0 ] && [ "$(at "$2")" -gt 0 ] && [ "$(at "$1")" -lt "$(at "$2")" ]; }

# systemd, goodbye fails: one line says so and the uninstall goes on exactly as before.
run26 --remote-update on
printf '1\n' >"$work/goodbye-exit"
uninstall26
if [ "$code" -eq 0 ] && grep -q "^$NOT_TOLD\$" "$work/out.txt" && ! grep -q "^$TOLD\$" "$work/out.txt" &&
  before 'runuser -u fivo-gateway -- .*/usr/local/bin/fivo-gateway goodbye$' '^systemctl disable --now fivo-gateway.service$' &&
  grep -q '^Removed the service fivo-gateway\.$' "$work/out.txt" &&
  [ ! -e "$root/etc/systemd/system/fivo-gateway.service" ] && [ ! -e "$root/usr/local/bin/fivo-gateway" ] &&
  [ ! -e "$root/opt/fivo-gateway" ] && [ -f "$state/identity.json" ] &&
  grep -q 'The state (keys, certificate, queue, log) is kept' "$work/out.txt" &&
  grep -q 'Rob must also revoke this gateway' "$work/out.txt"; then
  pass '--uninstall (systemd): a goodbye that fails prints one line and the uninstall goes on; the state is kept'
else
  fail "--uninstall (systemd) stopped on a failed goodbye, or did not try it first (exit $code)"
fi

# systemd, with --remove-state: goodbye --state-removed runs while the identity is still
# there, before the service is stopped and before the state folder is deleted.
printf '{}\n' >"$state/identity.json"
run26 --remote-update on
printf '0\n' >"$work/goodbye-exit"
uninstall26 --remove-state
if [ "$code" -eq 0 ] && grep -q "^$TOLD\$" "$work/out.txt" && ! grep -q "^$NOT_TOLD\$" "$work/out.txt" &&
  before 'runuser -u fivo-gateway -- .*/usr/local/bin/fivo-gateway goodbye --state-removed$' '^identity present at goodbye$' &&
  before '^identity present at goodbye$' '^systemctl disable --now fivo-gateway-update.path$' &&
  before '^identity present at goodbye$' '^systemctl disable --now fivo-gateway.service$' &&
  [ ! -e "$state" ] && grep -q '^Removed the state folder' "$work/out.txt"; then
  pass '--uninstall --remove-state (systemd): goodbye --state-removed runs first, with the identity still there'
else
  fail "--uninstall --remove-state (systemd) did not say goodbye first (exit $code)"
fi

# systemd, the proxy the service used is given to goodbye.
mkdir -p "$state"
printf '{}\n' >"$state/identity.json"
run26 --remote-update on --proxy http://proxy.example:3128
cat >"$work/bin26/runuser" <<STUB
#!/bin/sh
echo "runuser \$* proxy=\${HTTPS_PROXY:-none}" >>"$work/calls.log"
exit 0
STUB
uninstall26
if [ "$code" -eq 0 ] && grep -q 'fivo-gateway goodbye proxy=http://proxy.example:3128$' "$work/calls.log"; then
  pass '--uninstall (systemd): goodbye goes through the proxy the service used'
else
  fail "--uninstall (systemd) did not give goodbye the proxy (exit $code)"
fi

# Nothing installed: no goodbye is tried and nothing is said about it.
uninstall26
if [ "$code" -eq 0 ] && ! grep -q 'goodbye' "$work/calls.log" && ! grep -q 'Fivo was' "$work/out.txt" &&
  grep -q '^No Fivo gateway service or container on this machine\.$' "$work/out.txt"; then
  pass '--uninstall with nothing installed tries no goodbye'
else
  fail "--uninstall with nothing installed tried a goodbye (exit $code)"
fi

# The container kind. "docker" answers the inspect calls from files.
cat >"$work/bin26/docker" <<STUB
#!/bin/sh
echo "docker \$* proxy=\${HTTPS_PROXY:-none}" >>"$work/calls.log"
case "\$*" in
  'container inspect --format {{.State.Running}} fivo-gateway') cat "$work/docker-running" ;;
  'container inspect --format {{.Config.Image}} fivo-gateway') echo 'made-up.example/fivo-gateway@sha256:made-up' ;;
  'container inspect --format {{range .Config.Env}}{{println .}}{{end}} fivo-gateway') cat "$work/docker-env" ;;
  'volume inspect fivo-gateway') exit 1 ;;
  *' goodbye' | *' goodbye --state-removed')
    if [ "\$(cat "$work/goodbye-exit")" -ne 0 ]; then exit 1; fi
    echo "$TOLD"
    ;;
esac
exit 0
STUB
chmod +x "$work/bin26/docker"
printf 'PATH=/usr/bin\n' >"$work/docker-env"

printf 'true\n' >"$work/docker-running"
printf '0\n' >"$work/goodbye-exit"
uninstall26
if [ "$code" -eq 0 ] && grep -q "^$TOLD\$" "$work/out.txt" &&
  before '^docker exec fivo-gateway fivo-gateway goodbye proxy=none$' '^docker rm -f fivo-gateway ' &&
  grep -q '^Removed the container fivo-gateway\.$' "$work/out.txt"; then
  pass '--uninstall (container, running): goodbye runs in the container before it is removed'
else
  fail "--uninstall (container, running) did not say goodbye first (exit $code)"
fi

printf '1\n' >"$work/goodbye-exit"
uninstall26 --remove-state
if [ "$code" -eq 0 ] && grep -q "^$NOT_TOLD\$" "$work/out.txt" &&
  before '^docker exec fivo-gateway fivo-gateway goodbye --state-removed ' '^docker rm -f fivo-gateway ' &&
  grep -q '^Removed the container fivo-gateway\.$' "$work/out.txt"; then
  pass '--uninstall (container): a goodbye that fails prints one line and the container is still removed'
else
  fail "--uninstall (container) stopped on a failed goodbye (exit $code)"
fi

# A stopped container: one run of its own image on the state volume, never pulled, with the
# proxy the container had.
printf 'false\n' >"$work/docker-running"
printf '0\n' >"$work/goodbye-exit"
printf 'PATH=/usr/bin\nHTTPS_PROXY=http://proxy.example:3128\n' >"$work/docker-env"
uninstall26 --remove-state
if [ "$code" -eq 0 ] && grep -q "^$TOLD\$" "$work/out.txt" && ! grep -q '^docker exec ' "$work/calls.log" &&
  before "^docker run --rm --pull never -e HTTPS_PROXY -v fivo-gateway:$state made-up.example/fivo-gateway@sha256:made-up goodbye --state-removed proxy=http://proxy.example:3128\$" '^docker rm -f fivo-gateway '; then
  pass '--uninstall (container, stopped): goodbye runs once on the state volume before the container is removed'
else
  fail "--uninstall (container, stopped) did not say goodbye first (exit $code)"
fi

if [ "$failures" -ne 0 ]; then
  printf '%s test(s) failed\n' "$failures"
  exit 1
fi
printf 'all install.sh tests passed\n'

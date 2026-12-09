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
for name in fivo-gateway-windows-x64.exe fivo-gateway-service.exe fivo-gateway-service.xml fivo-gateway-linux-x64.cjs; do
  printf 'made-up content of %s\n' "$name" >"$work/assets/$name"
done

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

if [ "$failures" -ne 0 ]; then
  printf '%s test(s) failed\n' "$failures"
  exit 1
fi
printf 'all install.sh tests passed\n'

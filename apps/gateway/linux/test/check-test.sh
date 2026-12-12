#!/bin/sh
# Tests of fivo-gateway-check.sh on made-up machines: planted folders under a test root and
# stand-ins for systemctl, docker and pgrep on the PATH. No Docker and no service is used.
#
#   sh apps/gateway/linux/test/check-test.sh [path to fivo-gateway-check.sh]
#
# 1. An empty machine: "No Fivo gateway on this machine."
# 2. A gateway with its identity: one "found" line with the id and the Fivo address, running
#    and stopped, and nothing else from the state folder (org_id, keys, config, queue, log).
# 3. Folders and a unit but no identity: the "Traces" line.
# 4. A malformed id, a Fivo address that is not https, a linked identity file: no identity.
# 5. A docker that does not answer is not asked anything more.
# 6. Every run exits 0, changes no file and prints nothing on standard error.
set -eu

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
script=${1:-$here/../fivo-gateway-check.sh}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
failures=0

fail() {
  printf 'FAIL: %s\n' "$*"
  failures=$((failures + 1))
}
pass() { printf 'ok: %s\n' "$*"; }

# Made-up values. The id and the address may be printed; nothing else below ever may.
ID='0b6f3c1e-5a47-4d2b-9c1f-3e8a7d6b5c40'
ORG='7d1e9a52-0c3b-4f6e-8a2d-1b9c4e5f6a70'
ADDRESS='https://gw.fivo.example'
SECRET='made-up-secret-9f3a1c7e5b2d4f60'

# Stand-ins. The files "unit" and "active" under $work say what systemctl answers; docker
# says it is not there; pgrep finds a process only when the file "process" exists.
mkdir "$work/bin"
cat >"$work/bin/systemctl" <<STUB
#!/bin/sh
echo "systemctl \$*" >>"$work/calls.log"
case "\$1" in
  cat) [ -f "$work/unit" ] ;;
  is-active) [ -f "$work/active" ] ;;
  *) echo "systemctl-changed" >>"$work/calls.log"; exit 1 ;;
esac
STUB
cat >"$work/bin/docker" <<STUB
#!/bin/sh
echo "docker \$*" >>"$work/calls.log"
exit 1
STUB
cat >"$work/bin/pgrep" <<STUB
#!/bin/sh
echo "pgrep \$*" >>"$work/calls.log"
[ -f "$work/process" ]
STUB
chmod +x "$work"/bin/*

root="$work/root"
state="$root/var/lib/fivo-gateway"
program="$root/opt/fivo-gateway"

reset() {
  rm -rf "$root" "$work/unit" "$work/active" "$work/process" "$work/calls.log"
  mkdir -p "$root"
}

# $1: gateway id, $2: Fivo address. Plants a whole state folder; only the two may be printed.
plant() {
  mkdir -p "$state" "$program"
  printf '{\n  "gateway_id": "%s",\n  "org_id": "%s",\n  "hub_url": "%s"\n}\n' "$1" "$ORG" "$2" >"$state/identity.json"
  printf 'key %s\n' "$SECRET" >"$state/tls.key"
  printf 'key %s\n' "$SECRET" >"$state/sealing.key"
  printf '{"password":"%s"}\n' "$SECRET" >"$state/config.json"
  printf '{"queue":"%s"}\n' "$SECRET" >"$state/queue.json"
  printf 'log line with a token %s\n' "$SECRET" >"$state/gateway.log"
  printf 'made-up program\n' >"$program/fivo-gateway.cjs"
}

listing() { (cd "$root" && find . | LC_ALL=C sort && find . -type f -exec cksum {} + | LC_ALL=C sort); }

# Runs the script on the made-up machine; keeps output, standard error and the exit code.
check() {
  before=$(listing)
  set +e
  PATH="$work/bin:$PATH" sh "$script" --test-root "$root" >"$work/out" 2>"$work/err"
  code=$?
  set -e
  out=$(cat "$work/out")
  [ "$code" -eq 0 ] || fail "$1: exit code $code, expected 0"
  [ ! -s "$work/err" ] || fail "$1: something on standard error"
  [ "$before" = "$(listing)" ] || fail "$1: the script changed a file"
  if grep -q -e "$SECRET" -e "$ORG" -e 'password' -e 'token' "$work/out" "$work/err"; then
    fail "$1: the output holds something from a file it must not print"
  fi
  if grep -q 'systemctl-changed' "$work/calls.log" 2>/dev/null; then
    fail "$1: systemctl was asked for something other than cat or is-active"
  fi
  if grep '^docker ' "$work/calls.log" 2>/dev/null | grep -qv '^docker version$'; then
    fail "$1: a docker that does not answer was asked for more"
  fi
}

expect() {
  if [ "$out" = "$2" ]; then
    pass "$1"
    printf '    %s\n' "$out"
  else
    fail "$1"
    printf '    expected: %s\n    got:      %s\n' "$2" "$out"
  fi
}

# 1.
reset
check 'empty machine'
expect 'an empty machine has no gateway' 'No Fivo gateway on this machine.'

# 2.
reset
plant "$ID" "$ADDRESS"
: >"$work/unit"
: >"$work/active"
check 'running gateway'
expect 'a running gateway is found by its unit and folders' \
  "Fivo gateway found: id $ID, Fivo address $ADDRESS, running, found by systemd unit, state folder, program folder."

rm "$work/active"
check 'stopped gateway'
expect 'a stopped gateway is found, stopped' \
  "Fivo gateway found: id $ID, Fivo address $ADDRESS, stopped, found by systemd unit, state folder, program folder."

reset
plant "$ID" "$ADDRESS"
rm -rf "$program"
: >"$work/process"
check 'state folder and process'
expect 'a state folder and a process, no unit' \
  "Fivo gateway found: id $ID, Fivo address $ADDRESS, running, found by state folder, process."

# 3.
reset
mkdir -p "$state" "$program"
: >"$work/unit"
check 'traces'
expect 'folders and a unit with no identity are traces' \
  'Traces of a Fivo gateway but no identity: systemd unit, state folder, program folder.'

# 4.
reset
plant 'not-a-uuid' "$ADDRESS"
check 'malformed id'
expect 'a malformed id counts as no identity' \
  'Traces of a Fivo gateway but no identity: state folder, program folder.'

reset
plant "$ID" 'http://gw.fivo.example'
check 'http address'
expect 'an address that is not https counts as no identity' \
  'Traces of a Fivo gateway but no identity: state folder, program folder.'

reset
plant "$ID" "https://gw.fivo.example/\$(id)"
check 'address with shell characters'
expect 'an address with other characters counts as no identity' \
  'Traces of a Fivo gateway but no identity: state folder, program folder.'

reset
plant "$ID" "$ADDRESS"
mv "$state/identity.json" "$work/elsewhere.json"
ln -s "$work/elsewhere.json" "$state/identity.json"
check 'linked identity'
expect 'a linked identity file is not followed' \
  'Traces of a Fivo gateway but no identity: state folder, program folder.'
rm -f "$work/elsewhere.json"

# A state folder closed to this user (not when the tests run as root, which reads anything).
if [ "$(id -u)" -ne 0 ]; then
  reset
  plant "$ID" "$ADDRESS"
  chmod 000 "$state"
  set +e
  PATH="$work/bin:$PATH" sh "$script" --test-root "$root" >"$work/out" 2>"$work/err"
  code=$?
  set -e
  chmod 700 "$state"
  out=$(cat "$work/out")
  [ "$code" -eq 0 ] || fail "closed state folder: exit code $code"
  expect 'a closed state folder says to run as root' \
    "Traces of a Fivo gateway but no identity: state folder, program folder.
Run as root to read the state folder."
fi

if [ "$failures" -ne 0 ]; then
  printf '%s check(s) failed\n' "$failures"
  exit 1
fi
echo 'check-test: all passed'

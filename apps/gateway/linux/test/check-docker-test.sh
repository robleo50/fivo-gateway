#!/bin/sh
# Test of fivo-gateway-check.sh against a real Docker: a container named fivo-gateway on the
# volume fivo-gateway, with a made-up identity in it, running and then stopped. Both times it
# must be found by container, with the right id: this is the proof that "docker cp" reads the
# identity out of a stopped container's volume.
#
#   sh apps/gateway/linux/test/check-docker-test.sh [path to fivo-gateway-check.sh]
#
# It refuses to start when a container or a volume named fivo-gateway already exists (that
# would be a real gateway), and removes the ones it made.
set -eu

here=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
script=${1:-$here/../fivo-gateway-check.sh}
IMAGE=${CHECK_TEST_IMAGE:-busybox:1.36}
NAME='fivo-gateway'
STATE='/var/lib/fivo-gateway'
failures=0

fail() {
  printf 'FAIL: %s\n' "$*"
  failures=$((failures + 1))
}
pass() { printf 'ok: %s\n' "$*"; }

if docker container inspect "$NAME" >/dev/null 2>&1 || docker volume inspect "$NAME" >/dev/null 2>&1; then
  echo "check-docker-test: a container or volume named $NAME is already on this machine; not touching it." >&2
  exit 1
fi

# Made-up values. Only the id and the address may be printed.
ID='4c2a9e17-8b3d-4f5a-a6c1-2d7e9f0b1a35'
ORG='e5b1c3a9-2f4d-4a6b-8c7e-9d0f1a2b3c4d'
ADDRESS='https://gw.fivo.example'
SECRET='made-up-secret-5d2c8e1f7a3b9c40'

work=$(mktemp -d)
# The script's own temporary folder: only what it leaves there counts. A CI runner's /tmp is
# shared with other jobs, whose tests make identity files of their own.
scratch="$work/tmp"
mkdir "$scratch"
cleanup() {
  docker rm -f "$NAME" >/dev/null 2>&1 || true
  docker volume rm "$NAME" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

# As install.sh does it: a named volume at the state path, closed to everyone but its owner.
docker volume create "$NAME" >/dev/null
printf '{"gateway_id":"%s","org_id":"%s","hub_url":"%s"}\n' "$ID" "$ORG" "$ADDRESS" |
  docker run --rm -i -v "$NAME:$STATE" "$IMAGE" sh -c \
    "cat >$STATE/identity.json && printf 'key $SECRET\n' >$STATE/tls.key && printf '{\"password\":\"$SECRET\"}\n' >$STATE/config.json && chown -R 1000:1000 $STATE && chmod 700 $STATE && chmod 600 $STATE/*"
docker run -d --name "$NAME" --user 1000:1000 -v "$NAME:$STATE" "$IMAGE" sleep 600 >/dev/null

check() {
  set +e
  # An empty test root: nothing of this machine's own folders is looked at.
  TMPDIR="$scratch" sh "$script" --test-root "$work" >"$work/out" 2>"$work/err"
  code=$?
  set -e
  out=$(cat "$work/out")
  [ "$code" -eq 0 ] || fail "$1: exit code $code, expected 0"
  if grep -q -e "$SECRET" -e "$ORG" "$work/out" "$work/err"; then
    fail "$1: the output holds something it must not print"
  fi
  if [ "$out" = "$2" ]; then
    pass "$1"
    printf '    %s\n' "$out"
  else
    fail "$1"
    printf '    expected: %s\n    got:      %s\n' "$2" "$out"
    cat "$work/err"
  fi
  [ -z "$(ls -A "$scratch")" ] || fail "$1: something was left behind in the temporary folder"
}

check 'a running container is found by container' \
  "Fivo gateway found: id $ID, Fivo address $ADDRESS, running, found by container, volume."

docker stop -t 1 "$NAME" >/dev/null
[ "$(docker container inspect --format '{{.State.Running}}' "$NAME")" = 'false' ] || fail 'the container did not stop'
check 'a stopped container is found by container (docker cp reads its volume)' \
  "Fivo gateway found: id $ID, Fivo address $ADDRESS, stopped, found by container, volume."

docker rm "$NAME" >/dev/null
check 'a volume with no container is a trace' \
  'Traces of a Fivo gateway but no identity: volume.'

if [ "$failures" -ne 0 ]; then
  printf '%s check(s) failed\n' "$failures"
  exit 1
fi
echo 'check-docker-test: all passed'

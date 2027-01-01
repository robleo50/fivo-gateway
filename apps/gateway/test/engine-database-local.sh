#!/bin/sh
# M40: engine-database-local.test.ts on Linux. The free space of a database is read only when the
# database is on the gateway's own machine, and CI's PostgreSQL is in another container. So the
# test itself runs inside the PostgreSQL image, with a copy of this checkout, starts its own server
# there and stops it. No network, and nothing stays.
#
#   sh apps/gateway/test/engine-database-local.sh        (needs Docker, and pnpm install before)
#
# The container gets its files by copy: no folder of this machine is mounted, so the script also
# works where Docker runs beside the caller (CI runners), as apps/engine-plugin/build.sh does.
set -eu

major=18
root="$(cd "$(dirname "$0")/../../.." && pwd)"
node="$(readlink -f "$(command -v node)")"
tools="$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/fivo-local.XXXXXX")"
box=""
clean() {
  rm -rf "$tools"
  if [ -n "$box" ]; then docker rm -f "$box" >/dev/null; fi
}
trap clean EXIT

cp "$node" "$tools/node"
# The official Node of today is linked against libatomic, which the PostgreSQL image does not have.
atomic="$(ldd "$node" | awk '/libatomic/ { print $3 }')"
if [ -n "$atomic" ]; then cp -L "$atomic" "$tools/libatomic.so.1"; fi

# PostgreSQL does not run as root, and looks its own user up by name.
uid="$(id -u)"
gid="$(id -g)"
if [ "$uid" = 0 ]; then
  uid=999
  gid=999
fi
echo "fivo:x:$uid:$gid::/tmp:/bin/sh" > "$tools/passwd"
chmod -R a+rX "$tools"

box="$(docker create --network none --user "$uid:$gid" -w "$root" \
  -e LD_LIBRARY_PATH=/opt/fivo -e HOME=/tmp -e CI=true -e ENGINE_DB_LOCAL_REQUIRED=1 \
  -e "ENGINE_DB_LOCAL_BIN=/usr/lib/postgresql/$major/bin" \
  -e "ENGINE_DB_PRINT=${ENGINE_DB_PRINT:-}" \
  --entrypoint /opt/fivo/node "postgres:$major" \
  node_modules/vitest/vitest.mjs run apps/gateway/test/engine-database-local.test.ts)"
docker cp "$tools/passwd" "$box:/etc/passwd"
docker cp "$tools/." "$box:/opt/fivo"
# The checkout at its own path: the links of node_modules stay right. Without the git history,
# and owned by the user of the test, which writes there.
tar -C / -cf - --owner="$uid" --group="$gid" --exclude="${root#/}/.git" "${root#/}" | docker cp - "$box:/"
docker start -a "$box"

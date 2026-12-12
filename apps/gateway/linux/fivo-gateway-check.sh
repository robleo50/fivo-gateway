#!/bin/sh
# Is there a Fivo gateway on this machine, and which one?
#
#   sh fivo-gateway-check.sh
#
# Read-only: it changes nothing on the machine, uses no network and always exits 0. It prints
# exactly one of:
#
#   No Fivo gateway on this machine.
#   Fivo gateway found: id <uuid>, Fivo address <url>, <running|stopped>, found by <traces>.
#   Traces of a Fivo gateway but no identity: <traces>.
#
# (one "found" line per gateway), and "Run as root to read the state folder." when the state
# folder is there but closed to this user.
#
# What it looks at: the systemd unit fivo-gateway, the folders /var/lib/fivo-gateway and
# /opt/fivo-gateway, processes whose program name is fivo-gateway (a count, never a command
# line) and, only when docker is installed and answers, the container fivo-gateway and the
# volume fivo-gateway.
#
# What it reads: identity.json, and from it the gateway id and the Fivo address only. Both are
# checked (a UUID, an https address) before they are printed. In a container the file is
# copied out with "docker cp" (which also works when the container is stopped) into a
# temporary folder that is removed again. It never opens a key, a certificate, config.json,
# the queue or the log, and it never reads a command line or an environment.
#
# Tests only: --test-root <folder> looks for the two folders under <folder>.
set -u

NAME='fivo-gateway'
STATE='/var/lib/fivo-gateway'
PROGRAM='/opt/fivo-gateway'
# Where the state volume is mounted inside the container (the image's own path).
CONTAINER_IDENTITY='/var/lib/fivo-gateway/identity.json'
# An identity file is a few hundred bytes. Nothing past this is read.
IDENTITY_LIMIT=65536

if [ "${1:-}" = '--test-root' ] && [ -n "${2:-}" ]; then
  STATE="$2$STATE"
  PROGRAM="$2$PROGRAM"
fi

has() { command -v "$1" >/dev/null 2>&1; }

# "a" and "b" joined as "a, b".
add() {
  if [ -n "$1" ]; then printf '%s, %s' "$1" "$2"; else printf '%s' "$2"; fi
}

# The string value of key $2 in the JSON file $1, or nothing. Only that value leaves here.
field() {
  head -c "$IDENTITY_LIMIT" "$1" 2>/dev/null | tr -d '\000\n\r' |
    sed -n 's/.*"'"$2"'"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p'
}

is_uuid() {
  printf '%s\n' "$1" |
    grep -Eqx '[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}'
}

is_https() {
  printf '%s\n' "$1" |
    grep -Eqx 'https://[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]{0,200})?'
}

# Sets id and address from the identity file $1; both stay empty unless both are valid.
id=''
address=''
read_identity() {
  id=''
  address=''
  # A plain file only: a link could point at any other file.
  if [ -L "$1" ] || [ ! -f "$1" ] || [ ! -r "$1" ]; then return 0; fi
  found_id=$(field "$1" gateway_id)
  found_address=$(field "$1" hub_url)
  if is_uuid "$found_id" && is_https "$found_address"; then
    id=$found_id
    address=$found_address
  fi
}

found=''
loose=''
closed=0

# 1. On the host: the systemd unit, the two folders, processes by program name.
traces=''
running=0
if has systemctl && systemctl cat "$NAME.service" >/dev/null 2>&1; then
  traces=$(add "$traces" 'systemd unit')
  if systemctl is-active --quiet "$NAME.service" >/dev/null 2>&1; then running=1; fi
fi
if [ -d "$STATE" ]; then traces=$(add "$traces" 'state folder'); fi
if [ -d "$PROGRAM" ]; then traces=$(add "$traces" 'program folder'); fi
if has pgrep && pgrep -x "$NAME" >/dev/null 2>&1; then
  traces=$(add "$traces" 'process')
  running=1
fi
if [ -d "$STATE" ]; then
  if [ ! -x "$STATE" ]; then
    closed=1
  elif [ -f "$STATE/identity.json" ] && [ ! -r "$STATE/identity.json" ]; then
    closed=1
  fi
fi
read_identity "$STATE/identity.json"
if [ -n "$id" ]; then
  if [ "$running" -eq 1 ]; then word='running'; else word='stopped'; fi
  found="Fivo gateway found: id $id, Fivo address $address, $word, found by $traces."
elif [ -n "$traces" ]; then
  loose=$traces
fi

# 2. In Docker, only when docker is installed and answers: the container and the volume.
if has docker && docker version >/dev/null 2>&1 </dev/null; then
  traces=''
  id=''
  address=''
  running=0
  if state=$(docker container inspect --format '{{.State.Running}}' "$NAME" 2>/dev/null </dev/null); then
    traces='container'
    if [ "$state" = 'true' ]; then running=1; fi
    # One file, copied out; works for a stopped container too. Removed right after.
    if copy=$(umask 077 && mktemp -d 2>/dev/null); then
      if docker cp "$NAME:$CONTAINER_IDENTITY" "$copy/identity.json" >/dev/null 2>&1 </dev/null; then
        read_identity "$copy/identity.json"
      fi
      rm -rf "$copy"
    fi
  fi
  if docker volume inspect "$NAME" >/dev/null 2>&1 </dev/null; then
    traces=$(add "$traces" 'volume')
  fi
  if [ -n "$id" ]; then
    if [ "$running" -eq 1 ]; then word='running'; else word='stopped'; fi
    line="Fivo gateway found: id $id, Fivo address $address, $word, found by $traces."
    if [ -n "$found" ]; then
      found=$(printf '%s\n%s' "$found" "$line")
    else
      found=$line
    fi
  elif [ -n "$traces" ]; then
    loose=$(add "$loose" "$traces")
  fi
fi

if [ -n "$found" ]; then
  printf '%s\n' "$found"
elif [ -n "$loose" ]; then
  printf 'Traces of a Fivo gateway but no identity: %s.\n' "$loose"
else
  printf 'No Fivo gateway on this machine.\n'
fi
if [ "$closed" -eq 1 ]; then printf 'Run as root to read the state folder.\n'; fi
exit 0

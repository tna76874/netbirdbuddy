#!/bin/sh
# netbirdbuddy watch – runs as the compose service <name>-watch next to the NetBird client
# (written by netbirdbuddy apply; do not edit, change watch: in .netbirdbuddy/peer.yml).
#
# Measured (NetBird 0.84): after an outage of the hub the client reconnects by itself, but
# its tunnels only come back after its back-off (24 s after one minute down, 2-3 minutes after
# two). `netbird down && netbird up` as soon as the hub answers brings them back at once.
#
#   no connection, the hub answers, for WATCH_RECONNECT_AFTER s  -> reconnect
#   still none WATCH_RESTART_AFTER s after that                 -> end NetBird (pid 1 of the
#                                                                  shared pid namespace); compose
#                                                                  restarts it (restart policy)
#   connected again by itself after an outage of RECONNECT_AFTER s -> reconnect once (tunnels)
#
# Talks to the daemon over its socket in the shared state volume (NB_DAEMON_ADDR). Nothing
# happens before the peer is registered (config.json) and the start grace is over.
set -u
INTERVAL=${WATCH_INTERVAL:-10}
RECONNECT_AFTER=${WATCH_RECONNECT_AFTER:-15}
RESTART_AFTER=${WATCH_RESTART_AFTER:-90}
GRACE=${WATCH_START_GRACE:-45}
HUB=${WATCH_HUB:?WATCH_HUB: management URL of the hub}
STATE=${NB_STATE_DIR:-/var/lib/netbird}

log() { echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) $*"; }

# management and signal connected (netbird status --json, without jq)
connected() {
  s=$(timeout 10 netbird status --json 2>/dev/null | tr -d ' \n\t') || return 1
  echo "$s" | grep -q '"management":{[^}]*"connected":true' &&
    echo "$s" | grep -q '"signal":{[^}]*"connected":true'
}

# the hub answers at all (any HTTP status counts; busybox wget fails on 4xx/5xx)
hub_answers() {
  out=$(wget -q -T 5 -O /dev/null "$HUB" 2>&1) && return 0
  echo "$out" | grep -q "server returned error"
}

reconnect() {
  timeout 20 netbird down >/dev/null 2>&1
  if timeout 60 netbird up >/dev/null 2>&1; then
    log "reconnected"
  else
    log "netbird up failed"
  fi
}

start=$(date +%s)
down_since=""
last_fix=""
waiting_logged=""
log "watching NetBird (hub $HUB, every ${INTERVAL}s; reconnect after ${RECONNECT_AFTER}s, restart after ${RESTART_AFTER}s)"
while :; do
  sleep "$INTERVAL"
  now=$(date +%s)
  if [ ! -s "$STATE/config.json" ] || [ $((now - start)) -lt "$GRACE" ]; then
    continue
  fi
  if connected; then
    # short gaps (also the one of our own reconnect) need nothing
    if [ -n "$down_since" ] && [ $((now - down_since)) -ge "$RECONNECT_AFTER" ] && [ -z "$last_fix" ]; then
      log "connected again after $((now - down_since))s - reconnecting once for the tunnels"
      reconnect
    elif [ -n "$down_since" ]; then
      log "connected again after $((now - down_since))s"
    fi
    down_since=""
    last_fix=""
    waiting_logged=""
    continue
  fi
  if [ -z "$down_since" ]; then
    down_since=$now
    log "no connection to the hub"
  fi
  if ! hub_answers; then
    if [ -z "$waiting_logged" ]; then
      log "the hub $HUB does not answer - waiting"
      waiting_logged=1
    fi
    continue
  fi
  if [ -z "$last_fix" ]; then
    if [ $((now - down_since)) -ge "$RECONNECT_AFTER" ]; then
      log "the hub answers, NetBird is not connected - reconnecting"
      reconnect
      last_fix=$now
    fi
  elif [ $((now - last_fix)) -ge "$RESTART_AFTER" ]; then
    log "still not connected - ending NetBird, compose starts it again"
    kill -TERM 1
    last_fix=$now
  fi
done

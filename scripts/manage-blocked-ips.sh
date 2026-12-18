#!/bin/sh
# HAProxy IP blocking management script
# Usage: ./manage-blocked-ips.sh [block|unblock|list|clear] [IP_ADDRESS]
#
# Thin shim: the work is done by hapctl.py (same subcommands, usage text,
# output and exit codes; exit 1 now also when HAProxy rejects a command or
# does not answer in time, instead of printing success). Map file:
# /etc/haproxy/blocked_ips.map (HAPROXY_BLOCKED_IPS_MAP overrides it).
# See scripts/hapctl.py.
DIR=$(dirname "$(readlink -f "$0" 2>/dev/null || echo "$0")")
[ -f "$DIR/hapctl.py" ] || DIR=/haproxy/scripts
exec python3 "$DIR/hapctl.py" --prog "$0" blocked-ips "$@"

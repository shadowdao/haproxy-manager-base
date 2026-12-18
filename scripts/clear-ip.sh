#!/bin/sh
# Clear a specific IP from the HAProxy `web` stick-table.
# Usage: ./clear-ip.sh <IP_ADDRESS>
#
# Thin shim: the work is done by hapctl.py (same usage text, output and exit
# codes; exit 1 now also when HAProxy rejects the command or the IP is still
# in the table afterwards). See scripts/hapctl.py.
DIR=$(dirname "$(readlink -f "$0" 2>/dev/null || echo "$0")")
[ -f "$DIR/hapctl.py" ] || DIR=/haproxy/scripts
exec python3 "$DIR/hapctl.py" --prog "$0" clear-ip "$@"

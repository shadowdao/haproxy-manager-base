#!/bin/sh
# Real-PHP parity check for the multipart rules (209630-209648) and mpguard.
# Starts php:8.3-cli and php:8.5-cli built-in servers (same rfc1867 parser as
# FPM/LSAPI) on loopback, runs `go test -tags phpparity`, removes them.
# Not part of the image build (no Docker there). Usage: php-parity/run.sh
set -eu
here=$(cd "$(dirname "$0")" && pwd)
urls=""
cleanup() { for v in 83 85; do docker rm -f "whp-mpguard-parity-php$v" >/dev/null 2>&1 || true; done; }
trap cleanup EXIT INT TERM
for v in 8.3 8.5; do
  n=$(echo "$v" | tr -d .)
  # The script is piped in (no bind mount): works when this runs inside a
  # container that talks to the host's Docker daemon. Reached by container IP
  # (PARITY_NET, default bridge) unless PARITY_PUBLISH=1 publishes on loopback.
  port=$((18000 + n))
  pub=""; [ "${PARITY_PUBLISH:-0}" = 1 ] && pub="-p 127.0.0.1:$port:8080"
  docker run -d --rm --name "whp-mpguard-parity-php$n" $pub ${PARITY_NET:+--network "$PARITY_NET"} \
    --entrypoint sh "php:$v-cli" -c 'mkdir -p /app && echo "$0" | base64 -d > /app/index.php && exec php -S 0.0.0.0:8080 -t /app' \
    "$(base64 -w0 "$here/dump.php")" >/dev/null
  if [ -n "$pub" ]; then addr=127.0.0.1:$port; else
    addr=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "whp-mpguard-parity-php$n"):8080; fi
  urls="$urls${urls:+,}$v=$addr"
done
sleep 2
cd "$here/.." && PHP_PARITY="$urls" go test -count=1 -tags phpparity -run PHPParity -v ./... 

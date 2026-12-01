#!/usr/bin/env bash
# Builds Dockerfile.ui with the pinned base image, runs it the way docker-compose.demo.yml does (read-only, no
# capabilities, only 127.0.0.1 published) against the demo log, and checks the promises of the image.
# Needs Docker. Used by CI (job "docker") and by hand: ./ops/docker-smoke.sh
set -euo pipefail
cd "$(dirname "$0")/.."
set -a; . ops/base-images.env; set +a
name=mwg-smoke; img=mwg-smoke:latest; port="${SMOKE_PORT:-8421}"   # the Host check expects the port the server believes it has (8421)
trap 'docker rm -f "$name" >/dev/null 2>&1 || true' EXIT
fail() { echo "FAIL: $*" >&2; docker logs "$name" 2>&1 | tail -5 >&2 || true; exit 1; }

docker build -q -f Dockerfile.ui --build-arg PYTHON_REF="$PYTHON_REF" -t "$img" . >/dev/null
docker run -d --name "$name" --read-only --tmpfs /tmp --cap-drop ALL --security-opt no-new-privileges:true \
  -p "127.0.0.1:${port}:8421" -v "$PWD/ops/demo/audit:/data/audit:ro" "$img" >/dev/null

for _ in $(seq 1 30); do docker logs "$name" 2>&1 | grep -q "listening on" && break; sleep 1; done
tok="$(docker logs "$name" 2>&1 | sed -n 's/.*#t=\([A-Za-z0-9_-]*\).*/\1/p' | tail -1)"
[ -n "$tok" ] || fail "no start line with a token"
base="http://127.0.0.1:${port}"
code() { curl -s -m 5 -o /dev/null -w '%{http_code}' "$@"; }

[ "$(code "$base/")" = 200 ]                                             || fail "index is not served"
[ "$(code "$base/api/v1/model")" = 401 ]                                 || fail "API without token must be 401"
[ "$(code -H 'Host: evil.example' "$base/")" = 421 ]                     || fail "foreign Host must be 421"
[ "$(code -H "Authorization: Bearer $tok" "$base/api/v1/health")" = 200 ] || fail "health with token must be 200"
curl -s -m 5 -H "Authorization: Bearer $tok" "$base/api/v1/model" \
  | python3 -c 'import sys,json; d=json.load(sys.stdin); assert d["summary"]["sessions"]==2 and d["chain"]["ok"] is True, d["summary"]' \
  || fail "demo log not read as two sessions with an intact chain"
[ "$(docker exec "$name" id -u)" = 1000 ]                                 || fail "must not run as root"
[ "$(docker inspect "$name" --format '{{.HostConfig.ReadonlyRootfs}}')" = true ] || fail "root filesystem must be read-only"
docker exec "$name" sh -c 'touch /data/audit/x 2>/dev/null' && fail "the log mount must be read-only" || true
[ "$(docker port "$name" 8421/tcp)" = "127.0.0.1:${port}" ]              || fail "port must be published on 127.0.0.1 only"
echo "docker smoke test: ok (image $img, base $PYTHON_REF)"

#!/usr/bin/env bash
# End-to-end test on kind: deploys the chart in detect mode, checks that attacks are logged but allowed,
# upgrades to block mode, checks that attacks and a custom rule are blocked, that WebSocket upgrades work,
# that the raw TCP passthrough port forwards traffic without WAF inspection, and that PROXY protocol ports
# pass the client address on (HTTPS: to the WAF and the upstream; TCP: removed, or sent on to the upstream).
#
# Env: CLUSTER (kind cluster name), NS, REL, IMG_TRAEFIK, IMG_CROWDSEC, CROWDSEC_VERSION, TAG, KEEP=1 to keep the cluster.
set -euo pipefail

CLUSTER=${CLUSTER:-crowdsec-waf-e2e}
NS=${NS:-waf-e2e}
REL=${REL:-waf}
TAG=${TAG:-e2e}
IMG_TRAEFIK=${IMG_TRAEFIK:-local/crowdsec-waf-traefik}
IMG_CROWDSEC=${IMG_CROWDSEC:-local/crowdsec-waf-crowdsec}
LOCAL_PORT=${LOCAL_PORT:-18443}
LOCAL_TCP_PORT=${LOCAL_TCP_PORT:-12883}
LOCAL_PP_PORT=${LOCAL_PP_PORT:-18444}          # -> 444, HTTPS with PROXY protocol
LOCAL_TCP_PP_PORT=${LOCAL_TCP_PP_PORT:-12884}  # -> 2884, TCP with PROXY protocol, header removed
LOCAL_LOOP_PP_PORT=${LOCAL_LOOP_PP_PORT:-12886} # -> 2886, TCP with PROXY protocol, sent on to 8444
ROOT=$(cd "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d)
PF_PID=""

for bin in kind kubectl helm docker curl openssl; do
  command -v "$bin" >/dev/null || { echo "missing required tool: $bin" >&2; exit 2; }
done

pass=0; fail=0
ok()   { echo "  PASS  $1"; pass=$((pass+1)); }
nok()  { echo "  FAIL  $1"; fail=$((fail+1)); }
check() { # check <description> <expected> <actual>
  if [ "$2" = "$3" ]; then ok "$1 (got $3)"; else nok "$1 (expected $2, got $3)"; fi
}

cleanup() {
  [ -n "$PF_PID" ] && kill "$PF_PID" 2>/dev/null || true
  if [ "${KEEP:-0}" != "1" ]; then kind delete cluster --name "$CLUSTER" >/dev/null 2>&1 || true; fi
  rm -rf "$WORK"
}
trap cleanup EXIT

k() { kubectl --context "kind-$CLUSTER" -n "$NS" "$@"; }
status() { curl -sk -o /dev/null -w '%{http_code}' --max-time 10 "$@" || true; }
ws_status() { # first status line of a WebSocket upgrade handshake
  curl -sk -i --max-time 4 -H 'Connection: Upgrade' -H 'Upgrade: websocket' \
    -H 'Sec-WebSocket-Version: 13' -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' \
    "https://localhost:$LOCAL_PORT/.ws" 2>/dev/null | head -1 | tr -d '\r' || true
}
# PROXY protocol requests: curl sends a PROXY v1 header with the given client address (curl 8.2+).
pp_status() { status --haproxy-protocol --haproxy-clientip "$1" "$2"; }      # pp_status <client-ip> <url>
pp_body() { curl -sk --max-time 10 --haproxy-protocol --haproxy-clientip "$1" "$2" 2>/dev/null || true; }
PP_TESTS=1
if ! curl --help all 2>/dev/null | grep -q -- "--haproxy-clientip"; then
  PP_TESTS=0; echo "NOTE: local curl ($(curl --version | head -1 | cut -d' ' -f2)) has no --haproxy-clientip (needs 8.2+): PROXY protocol checks are skipped"
fi
find_deploy() { k get deploy -o name | grep -- "$1" | head -1 | sed 's|.*/||'; }

echo "== cluster"
if ! kind get clusters | grep -qx "$CLUSTER"; then
  kind create cluster --name "$CLUSTER" --config "$ROOT/test/e2e/kind-config.yaml" --wait 120s
fi
kubectl config use-context "kind-$CLUSTER" >/dev/null

echo "== load images"
CS_VERSION=${CROWDSEC_VERSION:?CROWDSEC_VERSION must be set (see versions.env)}
kind load docker-image --name "$CLUSTER" "$IMG_TRAEFIK:$TAG" "$IMG_CROWDSEC:$TAG" "$IMG_CROWDSEC:$CS_VERSION"

echo "== prerequisites"
kubectl --context "kind-$CLUSTER" create namespace "$NS" --dry-run=client -o yaml | kubectl --context "kind-$CLUSTER" apply -f - >/dev/null
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=localhost" \
  -keyout "$WORK/tls.key" -out "$WORK/tls.crt" 2>/dev/null
k create secret tls waf-frontend-tls --cert="$WORK/tls.crt" --key="$WORK/tls.key" --dry-run=client -o yaml | k apply -f - >/dev/null
k apply -f "$ROOT/test/e2e/backend.yaml" >/dev/null
k rollout status deploy/echo --timeout=180s

deploy() { # deploy <mode>
  helm --kube-context "kind-$CLUSTER" upgrade --install "$REL" "$ROOT/charts/crowdsec-waf" -n "$NS" \
    -f "$ROOT/test/e2e/values.yaml" \
    --set image.repository="$IMG_TRAEFIK" --set image.tag="$TAG" --set image.pullPolicy=Never \
    --set crowdsec.image.repository="$IMG_CROWDSEC" --set crowdsec.image.tag="$CS_VERSION" \
    --set crowdsec.image.pullPolicy=Never \
    --set waf.mode="$1" --wait --timeout 8m
  k rollout restart "deploy/$(find_deploy appsec)" >/dev/null
  k rollout status "deploy/$(find_deploy appsec)" --timeout=300s
  k rollout status "deploy/$(find_deploy proxy)" --timeout=300s
  k rollout status "ds/$REL-agent" --timeout=300s
}

portforward() {
  [ -n "$PF_PID" ] && kill "$PF_PID" 2>/dev/null || true
  k port-forward "svc/$(k get svc -o name | grep -- 'proxy$' | sed 's|.*/||')" "$LOCAL_PORT:443" "$LOCAL_TCP_PORT:2883" \
    "$LOCAL_PP_PORT:444" "$LOCAL_TCP_PP_PORT:2884" "$LOCAL_LOOP_PP_PORT:2886" >/dev/null 2>&1 &
  PF_PID=$!
  for _ in $(seq 1 30); do
    [ "$(status "https://localhost:$LOCAL_PORT/")" != "000" ] && return 0
    sleep 1
  done
  echo "port-forward did not become ready" >&2; return 1
}

URL="https://localhost:$LOCAL_PORT"
SQLI="$URL/?id=1%27%20OR%20%271%27=%271"
TRAVERSAL="$URL/../../etc/passwd"
TCP_URL="http://localhost:$LOCAL_TCP_PORT"   # plain HTTP over the raw TCP passthrough port
PP_URL="https://localhost:$LOCAL_PP_PORT"

echo "== deploy (detect mode)"
deploy detect
portforward

echo "== detect mode: nothing is blocked, matches are alerted"
check "clean request"           200 "$(status "$URL/")"
check "SQL injection allowed"   200 "$(status "$SQLI")"
check "path traversal allowed"  200 "$(status --path-as-is "$TRAVERSAL")"
check "custom rule /debug allowed" 200 "$(status "$URL/debug")"
alerts=""
for _ in $(seq 1 20); do
  alerts=$(k exec "deploy/$(find_deploy lapi)" -- cscli alerts list -o json 2>/dev/null || true)
  [ -n "$alerts" ] && [ "$alerts" != "null" ] && [ "$alerts" != "[]" ] && break
  sleep 3
done
if [ -n "$alerts" ] && [ "$alerts" != "null" ] && [ "$alerts" != "[]" ]; then ok "alerts recorded in LAPI"; else nok "no alerts recorded in LAPI"; fi
if k exec "deploy/$(find_deploy lapi)" -- cscli capi status >/dev/null 2>&1; then nok "standalone: LAPI has a CAPI client"; else ok "standalone: no CAPI client in LAPI"; fi
# Agent: the proxy access log lines must be read and parsed. Bans cannot be shown here: port-forwarded
# traffic comes from 127.0.0.1, which the image whitelists.
parsed=""
for _ in $(seq 1 20); do
  parsed=$(k exec "ds/$REL-agent" -- cscli metrics show acquisition -o json 2>/dev/null | grep -Eo "\"parsed\": *[1-9][0-9]*" | head -1 || true)
  [ -n "$parsed" ] && break
  sleep 3
done
if [ -n "$parsed" ]; then ok "agent parses proxy access logs ($parsed)"; else nok "agent parsed no proxy access log lines"; fi
ws=$(ws_status); case "$ws" in *101*) ok "WebSocket upgrade ($ws)";; *) nok "WebSocket upgrade (got '$ws')";; esac

echo "== PROXY protocol: the client address from the header is used"
if [ "$PP_TESTS" = 1 ]; then
  if pp_body 203.0.113.10 "$PP_URL/" | grep -qi "^x-real-ip: 203.0.113.10"; then
    ok "HTTPS port 444: upstream sees the client address from the header"
  else nok "HTTPS port 444: upstream does not see 203.0.113.10 as X-Real-Ip"; fi
  if k logs "deploy/$(find_deploy proxy)" --tail=200 | grep -q "203.0.113.10"; then ok "HTTPS port 444: access log shows the client address"
  else nok "HTTPS port 444: client address missing in the access log"; fi
  check "PROXY header on 443 is not accepted" 000 "$(pp_status 203.0.113.10 "$URL/")"
  check "TCP port 2884: header removed before the upstream" 200 "$(pp_status 203.0.113.11 "http://localhost:$LOCAL_TCP_PP_PORT/")"
  if pp_body 203.0.113.12 "https://localhost:$LOCAL_LOOP_PP_PORT/" | grep -qi "^x-real-ip: 203.0.113.12"; then
    ok "TCP port 2886: PROXY header sent on to the upstream with the client address"
  else nok "TCP port 2886: client address 203.0.113.12 did not reach the upstream"; fi
fi

echo "== upgrade to block mode"
deploy block
portforward

echo "== block mode: proxy pulls decisions from the LAPI"
# Block mode streams IP decisions with the bouncer key. The LAPI records the plugin's user agent as
# the bouncer type only after a pull it accepted; a rejected key leaves it missing.
pulled=""
for _ in $(seq 1 30); do
  pulled=$(k exec "deploy/$(find_deploy lapi)" -- cscli bouncers list -o json 2>/dev/null | grep -o "Crowdsec-Bouncer-Traefik-Plugin" | head -1 || true)
  [ -n "$pulled" ] && break
  sleep 3
done
if [ -n "$pulled" ]; then ok "bouncer key accepted by LAPI"; else nok "LAPI never accepted a decisions pull from the proxy (bouncer key)"; fi

echo "== block mode: attacks are blocked"
check "clean request"             200 "$(status "$URL/")"
check "SQL injection blocked"     403 "$(status "$SQLI")"
check "path traversal blocked"    403 "$(status --path-as-is "$TRAVERSAL")"
check "custom rule /debug blocked" 403 "$(status "$URL/debug")"
ws=$(ws_status); case "$ws" in *101*) ok "WebSocket upgrade ($ws)";; *) nok "WebSocket upgrade (got '$ws')";; esac

echo "== block mode: decisions apply to the client address from the PROXY header"
if [ "$PP_TESTS" = 1 ]; then
  k exec "deploy/$(find_deploy lapi)" -- cscli decisions add -i 203.0.113.66 -d 10m -R e2e-proxy-protocol >/dev/null
  banned=""
  for _ in $(seq 1 15); do
    banned=$(pp_status 203.0.113.66 "$PP_URL/")
    [ "$banned" = 403 ] && break
    sleep 2
  done
  check "banned client address via PROXY header" 403 "$banned"
  check "other client address via PROXY header" 200 "$(pp_status 203.0.113.67 "$PP_URL/")"
  check "direct request while the ban is active" 200 "$(status "$URL/")"
  k exec "deploy/$(find_deploy lapi)" -- cscli decisions delete -i 203.0.113.66 >/dev/null || true
fi

echo "== TLS: post-quantum hybrid key exchange, classical fallback"
tls_group() { # tls_group <group>: the key exchange group the proxy negotiated, empty on failure
  openssl s_client -connect "localhost:$LOCAL_PORT" -servername localhost -groups "$1" </dev/null 2>/dev/null \
    | grep -Eo "Negotiated TLS1.3 group: [A-Za-z0-9]+|Server Temp Key: [A-Za-z0-9]+" | head -1 | sed "s/.*: //" || true
}
if openssl list -kem-algorithms 2>/dev/null | grep -qi mlkem; then
  check "PQC hybrid X25519MLKEM768 negotiated" X25519MLKEM768 "$(tls_group X25519MLKEM768)"
else
  echo "  SKIP  PQC handshake: local openssl ($(openssl version)) has no ML-KEM, needs OpenSSL 3.5+"
fi
check "classical X25519 fallback" X25519 "$(tls_group X25519)"

echo "== TCP passthrough: forwarded, not inspected"
check "TCP passthrough clean request"     200 "$(status "$TCP_URL/")"
check "TCP passthrough SQL injection"     200 "$(status "$TCP_URL/?id=1%27%20OR%20%271%27=%271")"
check "TCP passthrough custom rule /debug" 200 "$(status "$TCP_URL/debug")"

echo
echo "passed: $pass  failed: $fail"
if [ "$fail" -gt 0 ]; then
  echo "--- proxy logs"; k logs "deploy/$(find_deploy proxy)" --tail=40 || true
  echo "--- appsec logs"; k logs "deploy/$(find_deploy appsec)" --tail=60 || true
  echo "--- agent logs"; k logs "ds/$REL-agent" --tail=40 || true
  exit 1
fi

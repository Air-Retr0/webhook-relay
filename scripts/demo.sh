#!/usr/bin/env bash
# Creates a Stripe-style source, points it at the local sink, and sends events.
# Run after `docker compose up --build`.
set -euo pipefail
ADMIN=${ADMIN:-http://localhost:8081}
TOKEN=${RELAY_ADMIN_TOKEN:-dev-admin-token-change-me}
SECRET=${STRIPE_SECRET:-whsec_local_demo_secret}
auth=(-H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json")

echo "== create source 'stripe'"
curl -sS "${auth[@]}" -X POST "$ADMIN/admin/sources" \
  -d "{\"name\":\"stripe\",\"provider\":\"stripe\",\"secret\":\"$SECRET\"}" || true
echo
echo "== add destination -> sink"
curl -sS "${auth[@]}" -X POST "$ADMIN/admin/destinations" \
  -d '{"source":"stripe","url":"http://sink:9000/hook","max_in_flight":20}'
echo
echo "== send 50 signed events (10% provider retries)"
docker compose run --rm --entrypoint /usr/local/bin/testsender relay \
  -relay http://relay:8080 -public-url http://localhost:8080 -source stripe -secret "$SECRET" -n 50 -dup 0.1
sleep 3
echo "== queue"
curl -sS "${auth[@]}" "$ADMIN/admin/stats"; echo
echo "== sink"
curl -sS http://localhost:9000/stats; echo
echo "Prometheus: http://localhost:9090  (try relay_delivery_attempts_total)"
echo "Jaeger:     http://localhost:16686 (service webhook-relay)"

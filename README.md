<div align="center">

# webhook-relay

**Never lose a webhook.** A self-hosted relay that stores every event before it says "got it".

![Go](https://img.shields.io/badge/Go-1.26-00ADD8?logo=go&logoColor=white)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-queue-4169E1?logo=postgresql&logoColor=white)
![OpenTelemetry](https://img.shields.io/badge/OpenTelemetry-traced-425CC7?logo=opentelemetry&logoColor=white)
![License: MIT](https://img.shields.io/badge/license-MIT-lightgrey)

**15,000 events · 19 `kill -9`s · 9 database partitions · 0 lost**

[Quick start](#quick-start-docker-compose) · [Architecture](#architecture) · [Results](#measured-results)

</div>

---

A self-hosted webhook relay in Go and PostgreSQL. It receives webhooks from providers like Stripe, Twilio and Shopify, verifies their signatures, stores each one durably **before** acknowledging it, and delivers it to one or more destinations with retries, so a crash or outage on either side never loses an event.

- **Verified intake** for Stripe, Twilio, Shopify and [Standard Webhooks](https://www.standardwebhooks.com), with timestamp replay windows and constant-time comparison.
- **Durable before ack:** the event and its deliveries are committed in one statement before the 2xx goes out.
- **Idempotent:** provider retries are deduped by a unique constraint, safe across many ingest processes.
- **Postgres work queue:** `FOR UPDATE SKIP LOCKED` with leases, a reaper for crashed workers, and fencing tokens so stale workers can't overwrite results.
- **Retries** with capped exponential backoff and full jitter, `Retry-After` support, and a 72-hour window.
- **Fan-out** with per-destination concurrency caps and **circuit breakers**, so one bad endpoint can't starve the rest.
- **Dead-letter queue** with redrive, and **replay** by time range.
- **SSRF guard** that checks the resolved IP at dial time (blocks DNS rebinding and cloud metadata), no redirects.
- **Signed outbound deliveries** (Standard Webhooks) with a stable `webhook-id` receivers can dedupe on.
- **Secrets encrypted at rest** with AES-256-GCM.
- **Prometheus metrics** and **OpenTelemetry traces** linked from ingest to delivery.
- Docker Compose stack, CI, race-detector tests, and a chaos test that `kill -9`s processes and partitions the database mid-traffic.

## Measured results

From [`bench/README.md`](bench/README.md) (one shared 4 vCPU host running relay, Postgres, load generator and sink; durable commits on):

| | Result |
|---|---|
| Ingest throughput | 3,971 signed req/s, p99 70 ms (128 senders) |
| Steady-state delivery | 2,512 events/s with end-to-end p99 189 ms (32 senders) |
| Chaos (3 runs) | 15,000 acknowledged events, 19 `kill -9`s, 9 DB partitions: **0 lost**, 0.46 to 0.76% duplicates |
| Test coverage | 76.8% of statements in `internal/` |

## Architecture

```mermaid
flowchart LR
    P["Stripe · Twilio · Shopify"] -->|HTTPS POST| I["<b>ingest</b> (stateless)<br/>verify · dedupe · 202"]
    I -->|"one statement:<br/>event + N deliveries"| DB[("<b>Postgres</b><br/>sources · destinations<br/>events · deliveries · attempts")]
    DB -->|"SKIP LOCKED lease<br/>(token, expiry)"| W["<b>worker pool</b><br/>per-dest cap · breaker · backoff + jitter<br/>fenced finish · DLQ · reaper"]
    W -->|signed POST| D["destinations"]
```

Alongside: a janitor (advisory-lock leader), Prometheus `/metrics` and OTLP traces.

Ingest and workers run in one process by default (`RELAY_MODE=all`) or separately (`ingest`, `worker`) to scale independently. Workers on different machines coordinate only through row leases.

## Quick start (Docker Compose)

```bash
docker compose up -d --build
./scripts/demo.sh
```

That starts Postgres, the relay (ingest on `:8080`, admin on `127.0.0.1:8081`), a test sink that fails 20% of requests so you can watch retries, Prometheus (`:9090`) and Jaeger (`:16686`). The demo script creates a Stripe-style source, points it at the sink, and sends 50 signed events with some provider-style duplicates.

## Running without Docker

```bash
go build -o bin/ ./cmd/...
export RELAY_DATABASE_URL=postgres://relay:relay@localhost:5432/relay?sslmode=disable
export RELAY_ENCRYPTION_KEY=$(bin/relay genkey)
export RELAY_ADMIN_TOKEN=$(openssl rand -hex 24)
bin/relay serve
```

Migrations run automatically on start (or `relay migrate`).

## Configuration

<details>
<summary>All environment variables</summary>

| Variable | Default | Purpose |
|---|---|---|
| `RELAY_DATABASE_URL` | required | Postgres connection string |
| `RELAY_ENCRYPTION_KEY` | required | 32-byte base64 key for secrets at rest (`relay genkey`) |
| `RELAY_ADMIN_TOKEN` | required | Bearer token for the admin API (16+ chars) |
| `RELAY_MODE` | `all` | `all`, `ingest` or `worker` |
| `RELAY_LISTEN` | `:8080` | Public listener: `/ingest/{source}`, `/healthz`, `/readyz` |
| `RELAY_ADMIN_LISTEN` | `127.0.0.1:8081` | Private listener: `/admin/*`, `/metrics` |
| `RELAY_PUBLIC_URL` | `http://localhost:8080` | URL providers use to reach the relay (Twilio signs it) |
| `RELAY_MAX_BODY_BYTES` | `1048576` | Max webhook size |
| `RELAY_SIGNATURE_MAX_AGE` | `5m` | Replay window for timestamped signatures |
| `RELAY_WORKER_CONCURRENCY` | `64` | Max concurrent deliveries per process |
| `RELAY_LEASE_BATCH` | `32` | Rows claimed per lease query |
| `RELAY_LEASE_DURATION` | `60s` | Lease length; must exceed delivery timeout + 2s |
| `RELAY_DELIVERY_TIMEOUT` | `10s` | Per-attempt HTTP timeout |
| `RELAY_POLL_INTERVAL` | `100ms` | Idle poll interval |
| `RELAY_REAP_INTERVAL` | `5s` | How often expired leases are re-queued |
| `RELAY_RETRY_BASE` / `_CAP` | `5s` / `1h` | Backoff base and cap |
| `RELAY_RETRY_MAX_ATTEMPTS` / `_MAX_AGE` | `30` / `72h` | When to dead-letter |
| `RELAY_BREAKER_THRESHOLD` / `_COOLDOWN` | `5` / `30s` | Circuit breaker |
| `RELAY_RETENTION` | `168h` | Delete finished events older than this |
| `RELAY_ALLOW_HTTP` | `false` | Allow `http://` destinations (dev only) |
| `RELAY_SSRF_ALLOW_CIDRS` | empty | Private ranges to allow (dev only, e.g. a Docker network) |
| `OTEL_EXPORTER_OTLP_ENDPOINT` | empty | Enables tracing over OTLP/HTTP |

</details>

## Admin API

All endpoints need `Authorization: Bearer $RELAY_ADMIN_TOKEN` and live on the admin listener.

<details>
<summary>All admin endpoints</summary>

| Method and path | Purpose |
|---|---|
| `POST /admin/sources` `{name, provider, secret}` | Register an inbound source (`stripe`, `twilio`, `shopify`, `standard`) |
| `GET /admin/sources` | List sources |
| `POST /admin/destinations` `{source, url, max_in_flight}` | Add a destination; returns its signing secret **once** |
| `GET /admin/destinations?source=` | List destinations |
| `PATCH /admin/destinations/{id}` `{enabled}` | Enable or disable |
| `GET /admin/events/{id}` | Event, its deliveries and every attempt |
| `POST /admin/replay` `{source, from, to, destination_id?, event_type?}` | Re-deliver stored events |
| `GET /admin/dlq?destination_id=&after_id=&limit=` | List dead deliveries (keyset paginated) |
| `POST /admin/dlq/{id}/redrive` | Retry one dead delivery |
| `POST /admin/dlq/redrive` `{destination_id}` or `{all: true}` | Retry many |
| `GET /admin/stats` | Queue depth by state |

</details>

Point a provider at `https://<relay>/ingest/<source-name>`.

## What destinations receive

```
POST <destination url>
Content-Type: <original content type>
webhook-id: evt_<event>_<destination>       # stable across retries and replays: dedupe on it
webhook-timestamp: <unix seconds>
webhook-signature: v1,<base64 HMAC-SHA256>  # Standard Webhooks
X-Relay-Source / X-Relay-Event-Type / X-Relay-Delivery-Id / X-Relay-Attempt
traceparent: <W3C trace context>
<original body, byte for byte>
```

Any 2xx is success. 410 stops retries for that delivery. Everything else retries with backoff. Verify with any Standard Webhooks library, using the secret from destination creation.

## Testing

```bash
go test ./...                                    # unit tests (integration tests skip)
RELAY_TEST_DATABASE_URL=postgres://... go test -race ./...   # + integration and end-to-end
RELAY_TEST_DATABASE_URL=postgres://... go test -tags chaos -v ./test/chaos
./bench/run.sh                                   # load benchmark
```

Integration tests give each test its own Postgres schema, so they run in parallel against one database.

## Security notes

- Admin API and `/metrics` bind to loopback by default. Keep them off the public internet.
- `RELAY_ALLOW_HTTP` and `RELAY_SSRF_ALLOW_CIDRS` exist for local development. Leave them unset in production.
- Payloads are stored in Postgres in plaintext for replay and deleted after `RELAY_RETENTION`. If webhooks carry personal information, treat the database accordingly (encryption at rest on the volume, access controls, and a retention period that matches your privacy obligations).
- The Compose file contains development-only secrets.

## Layout

```
cmd/relay         server binary (serve, migrate, genkey)
cmd/sink          test receiver
cmd/testsender    signed provider-style webhook sender
cmd/relaybench    load benchmark
internal/verify   provider signature verification
internal/ingest   public intake handler
internal/store    all SQL: queue, leases, DLQ, replay
internal/delivery worker pool
internal/backoff  backoff with full jitter
internal/breaker  circuit breaker
internal/ssrf     dial-time SSRF guard
internal/secretbox AES-256-GCM for secrets
internal/admin    management API
internal/telemetry Prometheus + OpenTelemetry
internal/janitor  retention with advisory-lock leader
test/chaos        kill -9 and partition test
bench/            benchmark script and results
```

## License

MIT

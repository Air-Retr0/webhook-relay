<div align="center">

# webhook-relay

**Never lose a webhook.** A self-hosted relay that saves every event before it says "got it",<br/>
then delivers it to your services with retries.

[![CI](https://github.com/Air-Retr0/webhook-relay/actions/workflows/ci.yml/badge.svg)](https://github.com/Air-Retr0/webhook-relay/actions/workflows/ci.yml)
[![Go Report Card](https://goreportcard.com/badge/github.com/Air-Retr0/webhook-relay)](https://goreportcard.com/report/github.com/Air-Retr0/webhook-relay)
![Go version](https://img.shields.io/github/go-mod/go-version/Air-Retr0/webhook-relay)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

**15,000 events · 19 `kill -9`s · 9 database partitions · 0 lost**

[Why](#why) · [Quick start](#quick-start) · [Features](#features) · [Architecture](#architecture) · [Results](#measured-results)

</div>

---

## Why

Stripe, Twilio and Shopify tell you about events by sending your server an HTTP request. If anything goes wrong on your side, events get lost or processed twice:

- **Reply, then crash before saving?** The provider thinks you have the event. It's gone.
- **Slow or down?** The provider retries, and you see the same event more than once.
- **Do the work inside the request?** You time out, the provider retries, and you do it twice.

webhook-relay sits in front of your services and follows the advice providers give but few apps implement: verify the signature, **save before acknowledging**, dedupe, then deliver from a queue. Delivery is at-least-once, and every delivery carries a stable `webhook-id`, so receivers can make it effectively-once.

## Quick start

```bash
docker compose up -d --build
./scripts/demo.sh
```

This starts Postgres, the relay (ingest on `:8080`, admin on `127.0.0.1:8081`), a test sink that **fails 20% of requests on purpose** so you can watch retries, Prometheus (`:9090`) and Jaeger (`:16686`). The demo registers a Stripe-style source, points it at the sink and sends 50 signed events, some of them duplicated the way providers retry.

Then look around:

```bash
# queue depth by state
curl -s -H "Authorization: Bearer dev-admin-token-change-me" localhost:8081/admin/stats

# one event, with every delivery attempt
curl -s -H "Authorization: Bearer dev-admin-token-change-me" localhost:8081/admin/events/<id>
```

Or open Jaeger and follow a single event from ingest to delivery.

## Features

**Reliability**
- **Durable before ack:** the event and its deliveries are committed in one statement before the 2xx goes out.
- **Idempotent intake:** provider retries are deduped by a unique constraint, safe across many ingest processes.
- **Postgres work queue:** `FOR UPDATE SKIP LOCKED` with leases, a reaper for crashed workers, and fencing tokens so stale workers can't overwrite results.
- **Retries** with capped exponential backoff and full jitter, `Retry-After` support and a 72-hour window.
- **Fan-out** with per-destination concurrency caps and **circuit breakers**, so one bad endpoint can't starve the rest.
- **Dead-letter queue** with redrive, and **replay** by time range.

**Security**
- **Verified intake** for Stripe, Twilio, Shopify and [Standard Webhooks](https://www.standardwebhooks.com), with replay windows and constant-time comparison.
- **SSRF guard** that checks the resolved IP when connecting, which blocks DNS rebinding and cloud metadata. No redirects.
- **Signed outbound deliveries** (Standard Webhooks) receivers can verify with any library.
- **Secrets encrypted at rest** with AES-256-GCM.

**Operations**
- **Prometheus metrics** and **OpenTelemetry traces** linked from ingest to delivery.
- Run as one process or split ingest and workers to scale them separately.
- Docker Compose stack, CI with the race detector, and a **chaos test** that `kill -9`s processes and partitions the database mid-traffic.

## Measured results

From [`bench/README.md`](bench/README.md): one shared 4 vCPU host running the relay, Postgres, load generator and sink, with durable commits on.

| | Result |
|---|---|
| Ingest throughput | 3,971 signed req/s, p99 70 ms (128 senders) |
| Steady-state delivery | 2,512 events/s, end-to-end p99 189 ms (32 senders) |
| Chaos (3 runs) | 15,000 acknowledged events, 19 `kill -9`s, 9 DB partitions: **0 lost**, 0.46 to 0.76% duplicates |
| Test coverage | 76.8% of statements in `internal/` |

## Architecture

```mermaid
flowchart LR
    P["Stripe · Twilio · Shopify"] -->|HTTPS POST| I["<b>ingest</b> (stateless)<br/>verify · dedupe · 202"]
    I -->|"one statement:<br/>event + N deliveries"| DB[("<b>Postgres</b><br/>sources · destinations<br/>events · deliveries · attempts")]
    DB -->|"SKIP LOCKED lease<br/>(token, expiry)"| W["<b>worker pool</b><br/>per-dest cap · breaker · backoff + jitter<br/>fenced finish · DLQ · reaper"]
    W -->|signed POST| D["your services"]
```

Alongside: a janitor (advisory-lock leader), Prometheus `/metrics` and OTLP traces.

Ingest and workers run in one process by default (`RELAY_MODE=all`) or separately (`ingest`, `worker`). Workers on different machines coordinate only through row leases.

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

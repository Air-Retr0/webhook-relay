# Benchmark and chaos results

All numbers below were measured on 2026-12-05 by running the commands shown. Raw output is in `bench/results/`.

## Environment

- **Host:** one cloud dev container, 4 vCPU (Intel Xeon @ 2.10 GHz), 15 GB RAM.
- **Postgres 16.15** on the same host, default durability: `fsync=on`, `synchronous_commit=on`. Every 202 means the event is on disk.
- **Relay, Postgres, load generator and sink all share those 4 vCPUs**, so they compete with each other. Treat these as a floor for the relay on dedicated hardware.
- Relay settings: `RELAY_WORKER_CONCURRENCY=128`, `RELAY_LEASE_BATCH=64`, `RELAY_DB_MAX_CONNS=32`, poll interval 100 ms (default).
- Load: Stripe-style signed events, ~1.3 KB each, closed loop (each sender waits for its response), 30 s per run. The sink verifies every outbound signature.

## Load benchmark (`./bench/run.sh`)

| Run | Events accepted (30 s) | Ingest req/s | Ingest p50 | Ingest p99 | Errors | Deliveries/s | End-to-end p50 | End-to-end p99 |
|---|---|---|---|---|---|---|---|---|
| 8 senders | 58,873 | 1,962 | 2.5 ms | 23.2 ms | 0 | 1,956 | 83 ms | 128 ms |
| 32 senders | 75,568 | 2,518 | 10.3 ms | 42.8 ms | 0 | 2,512 | 116 ms | 189 ms |
| 128 senders | 119,205 | 3,971 | 30.1 ms | 69.6 ms | 0 | 2,546 | 16.0 s | 18.6 s |
| 3-way fan-out, 32 senders | 62,589 (187,767 deliveries) | 2,086 | 13.6 ms | 42.2 ms | 0 | 3,452 | 15.4 s | 24.1 s |

Across all four runs: 0 errors, 0 duplicate deliveries, 0 bad signatures, and every accepted event was delivered.

**How to read it.**

- Up to about 2,500 events/s, delivery keeps pace with ingest and end-to-end p99 stays under 200 ms. Most of that latency is the 100 ms idle poll interval.
- Past that, ingest keeps accepting (3,971 req/s at 128 senders) while workers drain at roughly 2,500 to 3,500 deliveries/s. The queue absorbs the burst: the backlog grew during the 30 s run and drained 16.9 s after load stopped (24.4 s for fan-out). That's the queue doing its job, and it's why end-to-end latency jumps in those rows.
- Closed-loop load under-samples slow periods (coordinated omission). An open-loop generator at a fixed arrival rate would report higher tail latency.

## Chaos test (`go test -tags chaos ./test/chaos`)

Two relay processes share one database through a TCP proxy. A provider-style sender pushes 5,000 events at 250/s, retrying each until it gets a 2xx, and sends 10% of them twice on purpose. Meanwhile the test `kill -9`s a random relay process every 0.6 to 1.5 s and restarts it, and severs every Postgres connection for 2 s, three times.

| Run | Acknowledged | Delivered (unique) | Lost | Duplicate deliveries | kill -9s | DB partitions | Rows not succeeded |
|---|---|---|---|---|---|---|---|
| 1 | 5,000 | 5,000 | 0 | 23 (0.46%) | 6 | 3 | 0 |
| 2 | 5,000 | 5,000 | 0 | 26 (0.52%) | 6 | 3 | 0 |
| 3 | 5,000 | 5,000 | 0 | 38 (0.76%) | 7 | 3 | 0 |

**Total: 15,000 acknowledged events, 19 kill -9s, 9 database partitions, 0 lost.** Duplicates come from workers killed after the destination received the POST but before the success was recorded; the lease expires and the delivery is sent again. That is the at-least-once contract, and receivers dedupe on `webhook-id`.

## Reproduce

```bash
# Benchmark (needs a Postgres database)
BENCH_DATABASE_URL=postgres://relay:relay@localhost:5432/relay_bench?sslmode=disable ./bench/run.sh

# Chaos
RELAY_TEST_DATABASE_URL=postgres://relay:relay@localhost:5432/relay_test?sslmode=disable \
  CHAOS_REPORT=$PWD/bench/results/chaos.json go test -tags chaos -v -timeout 10m ./test/chaos
```

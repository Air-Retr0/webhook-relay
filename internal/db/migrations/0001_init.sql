-- Sources are inbound providers (one per Stripe account, Twilio number, Shopify store...).
CREATE TABLE sources (
    id          bigserial PRIMARY KEY,
    name        text NOT NULL UNIQUE CHECK (name ~ '^[a-z0-9][a-z0-9_-]{0,62}$'),
    provider    text NOT NULL CHECK (provider IN ('stripe', 'twilio', 'shopify', 'standard')),
    secret_enc  bytea NOT NULL,               -- AES-256-GCM, never stored in plaintext
    created_at  timestamptz NOT NULL DEFAULT now()
);

-- Destinations are where a source's events get fanned out to.
CREATE TABLE destinations (
    id                  bigserial PRIMARY KEY,
    source_id           bigint NOT NULL REFERENCES sources (id) ON DELETE CASCADE,
    url                 text NOT NULL,
    signing_secret_enc  bytea NOT NULL,       -- for outbound Standard Webhooks signatures
    enabled             boolean NOT NULL DEFAULT true,
    max_in_flight       int NOT NULL DEFAULT 10 CHECK (max_in_flight BETWEEN 1 AND 1000),
    created_at          timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX destinations_source ON destinations (source_id) WHERE enabled;

-- Events are immutable once written. The unique key is the idempotency boundary.
CREATE TABLE events (
    id            bigserial PRIMARY KEY,
    source_id     bigint NOT NULL REFERENCES sources (id) ON DELETE CASCADE,
    dedupe_key    text NOT NULL,
    event_type    text NOT NULL DEFAULT '',
    content_type  text NOT NULL DEFAULT 'application/octet-stream',
    headers       jsonb NOT NULL DEFAULT '{}',
    payload       bytea NOT NULL,
    traceparent   text NOT NULL DEFAULT '',
    received_at   timestamptz NOT NULL DEFAULT now(),
    CONSTRAINT events_dedupe UNIQUE (source_id, dedupe_key)
);
CREATE INDEX events_source_received ON events (source_id, received_at);
CREATE INDEX events_received ON events (received_at);

-- One row per (event, destination): the unit of work in the queue.
CREATE TABLE deliveries (
    id                bigserial PRIMARY KEY,
    event_id          bigint NOT NULL REFERENCES events (id) ON DELETE CASCADE,
    destination_id    bigint NOT NULL REFERENCES destinations (id) ON DELETE CASCADE,
    origin            text NOT NULL DEFAULT 'ingest' CHECK (origin IN ('ingest', 'replay')),
    state             text NOT NULL DEFAULT 'pending' CHECK (state IN ('pending', 'inflight', 'succeeded', 'dead')),
    attempts          int NOT NULL DEFAULT 0,
    retry_window_start timestamptz NOT NULL DEFAULT now(), -- reset on redrive
    next_attempt_at   timestamptz NOT NULL DEFAULT now(),
    lease_token       uuid,
    lease_expires_at  timestamptz,
    last_status       int,
    last_error        text,
    created_at        timestamptz NOT NULL DEFAULT now(),
    completed_at      timestamptz
);
-- Partial indexes keep the hot queue small no matter how much history piles up.
CREATE INDEX deliveries_ready    ON deliveries (next_attempt_at) WHERE state = 'pending';
CREATE INDEX deliveries_inflight ON deliveries (lease_expires_at) WHERE state = 'inflight';
CREATE INDEX deliveries_dead     ON deliveries (destination_id, id) WHERE state = 'dead';
CREATE INDEX deliveries_event    ON deliveries (event_id);
CREATE INDEX deliveries_destination ON deliveries (destination_id);

-- Append-only audit log of every HTTP attempt.
CREATE TABLE attempts (
    id           bigserial PRIMARY KEY,
    delivery_id  bigint NOT NULL REFERENCES deliveries (id) ON DELETE CASCADE,
    attempt      int NOT NULL,
    started_at   timestamptz NOT NULL,
    duration_ms  int NOT NULL,
    status_code  int,
    error        text,
    outcome      text NOT NULL
);
CREATE INDEX attempts_delivery ON attempts (delivery_id);

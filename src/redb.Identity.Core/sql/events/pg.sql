-- PostgreSQL statements of IdentityEventStore. Sections start with "-- @name <key>"; the store reads
-- them by key. Positional parameters @p0.. (rewritten to $1.. by the redb connection). Every time
-- comparison and every stored time uses the database clock (now()), never the clock of the node.

-- @name create_outbox
CREATE TABLE IF NOT EXISTS identity_delivery_outbox (
    id              BIGSERIAL PRIMARY KEY,
    delivery_id     UUID NOT NULL,
    event_id        UUID NOT NULL,
    kind            VARCHAR(20) NOT NULL,
    destination     VARCHAR(200) NOT NULL,
    event_type      VARCHAR(100) NOT NULL,
    payload         TEXT NOT NULL,
    status          VARCHAR(20) NOT NULL DEFAULT 'pending',
    attempts        INTEGER NOT NULL DEFAULT 0,
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    lease_until     TIMESTAMPTZ NULL,
    leased_by       VARCHAR(200) NULL,
    last_error      VARCHAR(1000) NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    finished_at     TIMESTAMPTZ NULL,
    CONSTRAINT uq_outbox_delivery_id UNIQUE (delivery_id)
);
CREATE INDEX IF NOT EXISTS ix_outbox_due ON identity_delivery_outbox (status, next_attempt_at);
CREATE INDEX IF NOT EXISTS ix_outbox_destination ON identity_delivery_outbox (kind, destination, status);
CREATE INDEX IF NOT EXISTS ix_outbox_created ON identity_delivery_outbox (created_at);

-- @name insert_audit
INSERT INTO identity_audit_log
  (event_id, event_type, category, "timestamp", user_id, login, client_id, ip_address, user_agent, details, actor_subject)
VALUES
  (@p0, @p1, @p2, @p3, @p4, @p5, @p6, @p7, @p8, @p9, @p10);

-- @name insert_outbox
INSERT INTO identity_delivery_outbox (delivery_id, event_id, kind, destination, event_type, payload)
VALUES (@p0, @p1, @p2, @p3, @p4, @p5);

-- @name due
SELECT id, delivery_id, kind, destination, event_type, payload, attempts
FROM identity_delivery_outbox
WHERE status = 'pending' AND next_attempt_at <= now() AND (lease_until IS NULL OR lease_until < now())
ORDER BY next_attempt_at, id
LIMIT @p0;

-- @name claim
UPDATE identity_delivery_outbox
SET lease_until = now() + make_interval(secs => @p1), leased_by = @p2
WHERE id = @p0 AND status = 'pending' AND next_attempt_at <= now()
  AND (lease_until IS NULL OR lease_until < now()) AND attempts = @p3;

-- @name delivered
UPDATE identity_delivery_outbox
SET status = 'delivered', attempts = attempts + 1, finished_at = now(), lease_until = NULL, leased_by = NULL, last_error = NULL
WHERE id = @p0 AND leased_by = @p1;

-- @name retry
UPDATE identity_delivery_outbox
SET attempts = attempts + 1, next_attempt_at = now() + make_interval(secs => @p2 / 1000.0), last_error = @p3,
    lease_until = NULL, leased_by = NULL
WHERE id = @p0 AND leased_by = @p1;

-- @name failed
UPDATE identity_delivery_outbox
SET status = 'failed', attempts = attempts + 1, finished_at = now(), last_error = @p2, lease_until = NULL, leased_by = NULL
WHERE id = @p0 AND leased_by = @p1;

-- @name cancelled
UPDATE identity_delivery_outbox
SET status = 'cancelled', finished_at = now(), last_error = @p2, lease_until = NULL, leased_by = NULL
WHERE id = @p0 AND leased_by = @p1;

-- @name cleanup
-- One batch of finished rows past their retention: delivered after @p0 seconds, failed and cancelled after @p1.
-- A pending row is never touched.
DELETE FROM identity_delivery_outbox
WHERE id IN (
    SELECT id FROM identity_delivery_outbox
    WHERE (status = 'delivered' AND finished_at < now() - make_interval(secs => @p0))
       OR (status IN ('failed', 'cancelled') AND finished_at < now() - make_interval(secs => @p1))
    LIMIT @p2);

-- @name stats
SELECT COUNT(*) AS pending,
       COALESCE(EXTRACT(EPOCH FROM (now() - MIN(created_at)))::float8, 0) AS oldest_seconds
FROM identity_delivery_outbox
WHERE status = 'pending';

-- @name list
-- Filters are '' for "any".
SELECT id, delivery_id, event_id, kind, destination, event_type, status, attempts, last_error,
       to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') AS created_at,
       to_char(next_attempt_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') AS next_attempt_at,
       to_char(finished_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"') AS finished_at
FROM identity_delivery_outbox
WHERE (@p0 = '' OR status = @p0) AND (@p1 = '' OR kind = @p1) AND (@p2 = '' OR destination = @p2)
ORDER BY id DESC
LIMIT @p3 OFFSET @p4;

-- @name redeliver
-- A failed or cancelled row becomes due again, as a new run of attempts; any other row is left as it is.
UPDATE identity_delivery_outbox
SET status = 'pending', attempts = 0, next_attempt_at = now(), lease_until = NULL, leased_by = NULL,
    last_error = NULL, finished_at = NULL
WHERE id = @p0 AND status IN ('failed', 'cancelled');

-- @name status_of
SELECT status FROM identity_delivery_outbox WHERE id = @p0;

-- SQLite statements of IdentityEventStore. Sections start with "-- @name <key>"; the store reads
-- them by key. Times are julianday REAL values, as in identity_audit_log; every time comparison and
-- every stored time uses the database clock (julianday('now')), never the clock of the node.

-- @name create_outbox
CREATE TABLE IF NOT EXISTS identity_delivery_outbox (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    delivery_id     TEXT NOT NULL,
    event_id        TEXT NOT NULL,
    kind            TEXT NOT NULL,
    destination     TEXT NOT NULL,
    event_type      TEXT NOT NULL,
    payload         TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'pending',
    attempts        INTEGER NOT NULL DEFAULT 0,
    next_attempt_at REAL NOT NULL DEFAULT (julianday('now')),
    lease_until     REAL NULL,
    leased_by       TEXT NULL,
    last_error      TEXT NULL,
    created_at      REAL NOT NULL DEFAULT (julianday('now')),
    finished_at     REAL NULL,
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
WHERE status = 'pending' AND next_attempt_at <= julianday('now')
  AND (lease_until IS NULL OR lease_until < julianday('now'))
ORDER BY next_attempt_at, id
LIMIT @p0;

-- @name claim
UPDATE identity_delivery_outbox
SET lease_until = julianday('now') + (@p1 / 86400.0), leased_by = @p2
WHERE id = @p0 AND status = 'pending' AND next_attempt_at <= julianday('now')
  AND (lease_until IS NULL OR lease_until < julianday('now')) AND attempts = @p3;

-- @name delivered
UPDATE identity_delivery_outbox
SET status = 'delivered', attempts = attempts + 1, finished_at = julianday('now'), lease_until = NULL, leased_by = NULL, last_error = NULL
WHERE id = @p0 AND leased_by = @p1;

-- @name retry
UPDATE identity_delivery_outbox
SET attempts = attempts + 1, next_attempt_at = julianday('now') + (@p2 / 86400000.0), last_error = @p3,
    lease_until = NULL, leased_by = NULL
WHERE id = @p0 AND leased_by = @p1;

-- @name failed
UPDATE identity_delivery_outbox
SET status = 'failed', attempts = attempts + 1, finished_at = julianday('now'), last_error = @p2, lease_until = NULL, leased_by = NULL
WHERE id = @p0 AND leased_by = @p1;

-- @name cancelled
UPDATE identity_delivery_outbox
SET status = 'cancelled', finished_at = julianday('now'), last_error = @p2, lease_until = NULL, leased_by = NULL
WHERE id = @p0 AND leased_by = @p1;

-- @name cleanup
-- One batch of finished rows past their retention: delivered after @p0 seconds, failed and cancelled after @p1.
-- A pending row is never touched.
DELETE FROM identity_delivery_outbox
WHERE id IN (
    SELECT id FROM identity_delivery_outbox
    WHERE (status = 'delivered' AND finished_at < julianday('now') - (@p0 / 86400.0))
       OR (status IN ('failed', 'cancelled') AND finished_at < julianday('now') - (@p1 / 86400.0))
    LIMIT @p2);

-- @name stats
SELECT COUNT(*) AS pending,
       COALESCE((julianday('now') - MIN(created_at)) * 86400.0, 0) AS oldest_seconds
FROM identity_delivery_outbox
WHERE status = 'pending';

-- @name list
-- Filters are '' for "any".
SELECT id, delivery_id, event_id, kind, destination, event_type, status, attempts, last_error,
       strftime('%Y-%m-%dT%H:%M:%fZ', created_at) AS created_at,
       strftime('%Y-%m-%dT%H:%M:%fZ', next_attempt_at) AS next_attempt_at,
       strftime('%Y-%m-%dT%H:%M:%fZ', finished_at) AS finished_at
FROM identity_delivery_outbox
WHERE (@p0 = '' OR status = @p0) AND (@p1 = '' OR kind = @p1) AND (@p2 = '' OR destination = @p2)
ORDER BY id DESC
LIMIT @p3 OFFSET @p4;

-- @name redeliver
-- A failed or cancelled row becomes due again, as a new run of attempts; any other row is left as it is.
UPDATE identity_delivery_outbox
SET status = 'pending', attempts = 0, next_attempt_at = julianday('now'), lease_until = NULL, leased_by = NULL,
    last_error = NULL, finished_at = NULL
WHERE id = @p0 AND status IN ('failed', 'cancelled');

-- @name status_of
SELECT status FROM identity_delivery_outbox WHERE id = @p0;

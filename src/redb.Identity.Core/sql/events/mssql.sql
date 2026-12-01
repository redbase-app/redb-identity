-- SQL Server statements of IdentityEventStore. Sections start with "-- @name <key>"; the store reads
-- them by key. Positional parameters @p0... Every time comparison and every stored time uses the
-- database clock (SYSUTCDATETIME()), never the clock of the node.

-- @name create_outbox
IF OBJECT_ID(N'dbo.identity_delivery_outbox', N'U') IS NULL
BEGIN
    CREATE TABLE dbo.identity_delivery_outbox (
        id              BIGINT IDENTITY(1,1) PRIMARY KEY,
        delivery_id     UNIQUEIDENTIFIER NOT NULL,
        event_id        UNIQUEIDENTIFIER NOT NULL,
        kind            NVARCHAR(20) NOT NULL,
        destination     NVARCHAR(200) NOT NULL,
        event_type      NVARCHAR(100) NOT NULL,
        payload         NVARCHAR(MAX) NOT NULL,
        status          NVARCHAR(20) NOT NULL CONSTRAINT df_outbox_status DEFAULT N'pending',
        attempts        INT NOT NULL CONSTRAINT df_outbox_attempts DEFAULT 0,
        next_attempt_at DATETIME2 NOT NULL CONSTRAINT df_outbox_next DEFAULT SYSUTCDATETIME(),
        lease_until     DATETIME2 NULL,
        leased_by       NVARCHAR(200) NULL,
        last_error      NVARCHAR(1000) NULL,
        created_at      DATETIME2 NOT NULL CONSTRAINT df_outbox_created DEFAULT SYSUTCDATETIME(),
        finished_at     DATETIME2 NULL,
        CONSTRAINT uq_outbox_delivery_id UNIQUE (delivery_id)
    );
    CREATE INDEX ix_outbox_due ON dbo.identity_delivery_outbox (status, next_attempt_at);
    CREATE INDEX ix_outbox_destination ON dbo.identity_delivery_outbox (kind, destination, status);
    CREATE INDEX ix_outbox_created ON dbo.identity_delivery_outbox (created_at);
END;

-- @name insert_audit
INSERT INTO identity_audit_log
  (event_id, event_type, category, [timestamp], user_id, login, client_id, ip_address, user_agent, details, actor_subject)
VALUES
  (@p0, @p1, @p2, @p3, @p4, @p5, @p6, @p7, @p8, @p9, @p10);

-- @name insert_outbox
INSERT INTO dbo.identity_delivery_outbox (delivery_id, event_id, kind, destination, event_type, payload)
VALUES (@p0, @p1, @p2, @p3, @p4, @p5);

-- @name due
SELECT TOP (@p0) id, delivery_id, kind, destination, event_type, payload, attempts
FROM dbo.identity_delivery_outbox
WHERE status = N'pending' AND next_attempt_at <= SYSUTCDATETIME()
  AND (lease_until IS NULL OR lease_until < SYSUTCDATETIME())
ORDER BY next_attempt_at, id;

-- @name claim
UPDATE dbo.identity_delivery_outbox
SET lease_until = DATEADD(second, @p1, SYSUTCDATETIME()), leased_by = @p2
WHERE id = @p0 AND status = N'pending' AND next_attempt_at <= SYSUTCDATETIME()
  AND (lease_until IS NULL OR lease_until < SYSUTCDATETIME()) AND attempts = @p3;

-- @name delivered
UPDATE dbo.identity_delivery_outbox
SET status = N'delivered', attempts = attempts + 1, finished_at = SYSUTCDATETIME(), lease_until = NULL, leased_by = NULL, last_error = NULL
WHERE id = @p0 AND leased_by = @p1;

-- @name retry
UPDATE dbo.identity_delivery_outbox
SET attempts = attempts + 1, next_attempt_at = DATEADD(millisecond, @p2, SYSUTCDATETIME()), last_error = @p3,
    lease_until = NULL, leased_by = NULL
WHERE id = @p0 AND leased_by = @p1;

-- @name failed
UPDATE dbo.identity_delivery_outbox
SET status = N'failed', attempts = attempts + 1, finished_at = SYSUTCDATETIME(), last_error = @p2, lease_until = NULL, leased_by = NULL
WHERE id = @p0 AND leased_by = @p1;

-- @name cancelled
UPDATE dbo.identity_delivery_outbox
SET status = N'cancelled', finished_at = SYSUTCDATETIME(), last_error = @p2, lease_until = NULL, leased_by = NULL
WHERE id = @p0 AND leased_by = @p1;

-- @name cleanup
-- One batch of finished rows past their retention: delivered after @p0 seconds, failed and cancelled after @p1.
-- A pending row is never touched.
DELETE TOP (@p2) FROM dbo.identity_delivery_outbox
WHERE (status = N'delivered' AND finished_at < DATEADD(second, -@p0, SYSUTCDATETIME()))
   OR (status IN (N'failed', N'cancelled') AND finished_at < DATEADD(second, -@p1, SYSUTCDATETIME()));

-- @name stats
SELECT COUNT_BIG(*) AS pending,
       CAST(COALESCE(DATEDIFF_BIG(millisecond, MIN(created_at), SYSUTCDATETIME()), 0) AS float) / 1000.0 AS oldest_seconds
FROM dbo.identity_delivery_outbox
WHERE status = N'pending';

-- @name list
-- Filters are '' for "any".
SELECT id, delivery_id, event_id, kind, destination, event_type, status, attempts, last_error,
       CONVERT(nvarchar(30), created_at, 127) + N'Z' AS created_at,
       CONVERT(nvarchar(30), next_attempt_at, 127) + N'Z' AS next_attempt_at,
       CONVERT(nvarchar(30), finished_at, 127) + N'Z' AS finished_at
FROM dbo.identity_delivery_outbox
WHERE (@p0 = N'' OR status = @p0) AND (@p1 = N'' OR kind = @p1) AND (@p2 = N'' OR destination = @p2)
ORDER BY id DESC
OFFSET @p4 ROWS FETCH NEXT @p3 ROWS ONLY;

-- @name redeliver
-- A failed or cancelled row becomes due again, as a new run of attempts; any other row is left as it is.
UPDATE dbo.identity_delivery_outbox
SET status = N'pending', attempts = 0, next_attempt_at = SYSUTCDATETIME(), lease_until = NULL, leased_by = NULL,
    last_error = NULL, finished_at = NULL
WHERE id = @p0 AND status IN (N'failed', N'cancelled');

-- @name status_of
SELECT status FROM dbo.identity_delivery_outbox WHERE id = @p0;

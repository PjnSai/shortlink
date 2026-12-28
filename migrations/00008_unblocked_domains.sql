-- Gives each blocked domain an id, so the audit log can say which one it was
-- without naming it, and keeps a 90-day record of domains that were unblocked.

-- +goose Up
ALTER TABLE blocked_domains ADD COLUMN id bigint GENERATED ALWAYS AS IDENTITY UNIQUE;

CREATE TABLE unblocked_domains (
    id           bigint PRIMARY KEY,
    domain       text NOT NULL,
    reason       text,
    added_at     timestamptz NOT NULL,
    unblocked_at timestamptz NOT NULL DEFAULT now()
);

-- A record can be added or erased, but not changed or given another time.
REVOKE ALL ON unblocked_domains FROM shortlink_app;
GRANT SELECT, DELETE ON unblocked_domains TO shortlink_app;
GRANT INSERT (id, domain, reason, added_at) ON unblocked_domains TO shortlink_app;

-- +goose Down
DROP TABLE unblocked_domains;
ALTER TABLE blocked_domains DROP COLUMN id;

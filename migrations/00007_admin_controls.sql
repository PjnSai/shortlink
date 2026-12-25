-- What the admin controls need: when and why a link was disabled, holds, which
-- bulk action disabled it, and a 90-day record of deleted links.

-- +goose Up
ALTER TABLE links
    ADD COLUMN disabled_at    timestamptz,
    -- The audit_log id of the bulk disable, so it can be undone as one.
    ADD COLUMN bulk_action_id bigint,
    ADD COLUMN hold_until     timestamptz,
    ADD COLUMN hold_reason    text;

UPDATE links SET disabled_at = now() WHERE status = 'disabled';

ALTER TABLE links
    ADD CONSTRAINT links_disabled_at_check CHECK ((status = 'disabled') = (disabled_at IS NOT NULL)),
    ADD CONSTRAINT links_active_check CHECK (status = 'disabled' OR (disabled_reason IS NULL AND bulk_action_id IS NULL AND hold_until IS NULL)),
    ADD CONSTRAINT links_hold_check CHECK ((hold_until IS NULL) = (hold_reason IS NULL) AND hold_until <= disabled_at + interval '8760 hours'),
    ADD CONSTRAINT links_reasons_check CHECK (char_length(disabled_reason) <= 500 AND char_length(hold_reason) <= 500);

GRANT UPDATE (disabled_at, disabled_reason, bulk_action_id, hold_until, hold_reason) ON links TO shortlink_app;

CREATE INDEX links_disabled_at_idx ON links (disabled_at) WHERE disabled_at IS NOT NULL;
CREATE INDEX links_bulk_action_id_idx ON links (bulk_action_id) WHERE bulk_action_id IS NOT NULL;
-- For disabling every link by one creator.
CREATE INDEX links_creator_ip_hash_idx ON links (creator_ip_hash) WHERE creator_ip_hash IS NOT NULL;

CREATE TABLE deleted_links (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    code       text NOT NULL,
    target_url text NOT NULL,
    created_at timestamptz NOT NULL,
    deleted_at timestamptz NOT NULL DEFAULT now(),
    deleted_by text NOT NULL CHECK (deleted_by IN ('creator', 'admin'))
);

CREATE INDEX deleted_links_deleted_at_idx ON deleted_links (deleted_at);

-- A record can be added or erased, but not changed or given another time.
REVOKE ALL ON deleted_links FROM shortlink_app;
GRANT SELECT, DELETE ON deleted_links TO shortlink_app;
GRANT INSERT (code, target_url, created_at, deleted_by) ON deleted_links TO shortlink_app;

-- +goose Down
DROP TABLE deleted_links;
DROP INDEX links_creator_ip_hash_idx;
-- Taking the columns away takes their grants, indexes and checks too.
ALTER TABLE links
    DROP COLUMN hold_reason,
    DROP COLUMN hold_until,
    DROP COLUMN bulk_action_id,
    DROP COLUMN disabled_at,
    DROP CONSTRAINT IF EXISTS links_reasons_check;
REVOKE UPDATE (disabled_reason) ON links FROM shortlink_app;

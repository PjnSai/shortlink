-- Lets a create be repeated safely. The hash of the client's Idempotency-Key
-- sits on the link, so both are saved together or not at all. It's cleared by
-- the cleanup job after 24 hours.

-- +goose Up
ALTER TABLE links
    ADD COLUMN idempotency_key_hash bytea UNIQUE CHECK (octet_length(idempotency_key_hash) = 32);

GRANT UPDATE (idempotency_key_hash) ON links TO shortlink_app;

-- Keys whose link has been deleted, so a late repeat doesn't bring it back.
-- Erasing the 90-day record only blanks the pointer to it.
CREATE TABLE used_idempotency_keys (
    key_hash        bytea PRIMARY KEY CHECK (octet_length(key_hash) = 32),
    deleted_link_id bigint REFERENCES deleted_links (id) ON DELETE SET NULL,
    -- When the link was made, which is what the 24 hours count from.
    made_at         timestamptz NOT NULL
);

REVOKE ALL ON used_idempotency_keys FROM shortlink_app;
GRANT SELECT, INSERT, DELETE ON used_idempotency_keys TO shortlink_app;

-- +goose Down
DROP TABLE used_idempotency_keys;
ALTER TABLE links DROP COLUMN idempotency_key_hash;

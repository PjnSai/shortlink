-- Site-wide daily counters (new links, new referrer rows) and the creator's
-- keyed IP hash. The hash is cleared by the cleanup job after 30 days.

-- +goose Up
CREATE TABLE daily_counters (
    day   date NOT NULL,
    name  text NOT NULL CHECK (name ~ '^[a-z_]{1,40}$'),
    value bigint NOT NULL CHECK (value >= 0),
    PRIMARY KEY (day, name)
);

ALTER TABLE links
    ADD COLUMN creator_ip_hash bytea CHECK (octet_length(creator_ip_hash) = 32);

-- +goose Down
ALTER TABLE links DROP COLUMN creator_ip_hash;
DROP TABLE daily_counters;

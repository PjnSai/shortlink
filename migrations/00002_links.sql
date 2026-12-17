-- Links and the domain blocklist. The sequence stops at 2^42 - 1, the largest
-- id the code generator can permute.

-- +goose Up
CREATE SEQUENCE links_id_seq AS bigint MINVALUE 1 MAXVALUE 4398046511103 NO CYCLE;

CREATE TABLE links (
    id                bigint PRIMARY KEY,
    code              text NOT NULL UNIQUE CHECK (code ~ '^[0-9A-Za-z]{7}$'),
    target_url        text NOT NULL CHECK (char_length(target_url) <= 2048),
    target_host       text NOT NULL,
    status            text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
    disabled_reason   text,
    created_at        timestamptz NOT NULL DEFAULT now(),
    expires_at        timestamptz,
    manage_token_hash bytea NOT NULL CHECK (octet_length(manage_token_hash) = 32)
);

ALTER SEQUENCE links_id_seq OWNED BY links.id;

-- For disabling every link to a domain.
CREATE INDEX links_target_host_idx ON links (target_host);

-- Domains the admin blocks at runtime. The file blocklist covers the rest.
CREATE TABLE blocked_domains (
    domain   text PRIMARY KEY CHECK (domain = lower(domain)),
    reason   text,
    added_at timestamptz NOT NULL DEFAULT now()
);

-- +goose Down
DROP TABLE blocked_domains;
DROP TABLE links;

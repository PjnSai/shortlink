-- Invite codes, which code made each link, and settings the admin can change
-- while the server is running.

-- +goose Up
CREATE TABLE invite_codes (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    code_hash  bytea NOT NULL UNIQUE CHECK (octet_length(code_hash) = 32),
    label      text NOT NULL DEFAULT '' CHECK (char_length(label) <= 100),
    max_uses   integer NOT NULL CHECK (max_uses >= 1),
    uses       integer NOT NULL DEFAULT 0 CHECK (uses >= 0 AND uses <= max_uses),
    expires_at timestamptz NOT NULL,
    revoked_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT now()
);

ALTER TABLE links ADD COLUMN invite_id bigint REFERENCES invite_codes (id);

-- For disabling every link made with one code.
CREATE INDEX links_invite_id_idx ON links (invite_id) WHERE invite_id IS NOT NULL;

CREATE TABLE settings (
    key        text PRIMARY KEY CHECK (key ~ '^[a-z_]{1,40}$'),
    value      jsonb NOT NULL,
    updated_at timestamptz NOT NULL DEFAULT now()
);

-- +goose Down
DROP TABLE settings;
ALTER TABLE links DROP COLUMN invite_id;
DROP TABLE invite_codes;

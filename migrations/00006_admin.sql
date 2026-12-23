-- The admin account, its sessions, waits after wrong logins, and the audit
-- log. The app role gets only what logging in needs: the password and the
-- 2FA secret are set by the admin commands, which connect as the migrator.

-- +goose Up
CREATE TABLE admin_users (
    id              integer PRIMARY KEY DEFAULT 1 CHECK (id = 1),
    username        text NOT NULL CHECK (username ~ '^[a-z0-9._-]{3,32}$'),
    password_hash   text NOT NULL,
    totp_secret_enc bytea NOT NULL,
    totp_last_step  bigint NOT NULL,
    -- Wrong codes in a row, given with the right password. Enough of them
    -- close login.
    code_fails      integer NOT NULL DEFAULT 0 CHECK (code_fails >= 0),
    -- Failed tries of any kind since the last login, shown after the next one.
    failed_tries    integer NOT NULL DEFAULT 0 CHECK (failed_tries >= 0),
    last_login_at   timestamptz,
    created_at      timestamptz NOT NULL DEFAULT now()
);

REVOKE ALL ON admin_users FROM shortlink_app;
GRANT SELECT ON admin_users TO shortlink_app;
GRANT UPDATE (totp_last_step, code_fails, failed_tries, last_login_at)
    ON admin_users TO shortlink_app;

-- UNIQUE on admin_id allows one session at a time.
CREATE TABLE admin_sessions (
    token_hash        bytea PRIMARY KEY CHECK (octet_length(token_hash) = 32),
    admin_id          integer NOT NULL UNIQUE REFERENCES admin_users (id) ON DELETE CASCADE,
    created_at        timestamptz NOT NULL,
    last_seen_at      timestamptz NOT NULL,
    expires_at        timestamptz NOT NULL,
    previous_login_at timestamptz,
    failed_before     integer NOT NULL
);

REVOKE ALL ON admin_sessions FROM shortlink_app;
GRANT SELECT, INSERT, DELETE ON admin_sessions TO shortlink_app;
GRANT UPDATE (last_seen_at) ON admin_sessions TO shortlink_app;

-- One row per visitor with recent failed logins, under a keyed hash of the
-- address.
CREATE TABLE login_waits (
    visitor_hash   bytea PRIMARY KEY CHECK (octet_length(visitor_hash) = 32),
    fails          integer NOT NULL CHECK (fails >= 1),
    last_failed_at timestamptz NOT NULL,
    wait_until     timestamptz,
    blocked        boolean NOT NULL DEFAULT false
);

-- Holds ids and codes, never addresses, destinations or labels, because
-- entries can't be erased on request.
CREATE TABLE audit_log (
    id      bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    at      timestamptz NOT NULL DEFAULT now(),
    kind    text NOT NULL CHECK (kind IN ('important', 'routine')),
    actor   text NOT NULL CHECK (actor IN ('admin', 'cli', 'system')),
    action  text NOT NULL CHECK (action ~ '^[a-z0-9_]{1,40}$'),
    target  text NOT NULL DEFAULT '' CHECK (char_length(target) <= 40),
    details jsonb NOT NULL DEFAULT '{}' CHECK (octet_length(details::text) <= 500)
);

CREATE INDEX audit_log_kind_at_idx ON audit_log (kind, at);

-- No UPDATE or DELETE, and the app can't choose an entry's time.
REVOKE ALL ON audit_log FROM shortlink_app;
GRANT SELECT ON audit_log TO shortlink_app;
GRANT INSERT (kind, actor, action, target, details) ON audit_log TO shortlink_app;

-- Runs with the owner's rights, so the app can erase old entries and nothing
-- else. The periods are fixed here so a caller can't shorten them.
-- +goose StatementBegin
CREATE FUNCTION erase_old_audit(batch integer) RETURNS bigint
LANGUAGE sql SECURITY DEFINER SET search_path = shortlink, pg_temp
AS $$
    WITH old AS (
        SELECT id FROM audit_log
        WHERE (kind = 'important' AND at < now() - interval '1 year')
           OR (kind = 'routine' AND at < now() - interval '30 days')
        LIMIT greatest(batch, 0)
    ), gone AS (
        DELETE FROM audit_log WHERE id IN (SELECT id FROM old) RETURNING 1
    )
    SELECT count(*) FROM gone
$$;
-- +goose StatementEnd

REVOKE ALL ON FUNCTION erase_old_audit(integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION erase_old_audit(integer) TO shortlink_app;

-- Where a link points can't be changed by the app role. A later migration
-- that adds a column the app updates has to add it here with a GRANT.
REVOKE UPDATE ON links FROM shortlink_app;
GRANT UPDATE (status, manage_token_hash, creator_ip_hash) ON links TO shortlink_app;

-- +goose Down
REVOKE UPDATE ON links FROM shortlink_app;
GRANT UPDATE ON links TO shortlink_app;
DROP FUNCTION erase_old_audit(integer);
DROP TABLE audit_log;
DROP TABLE login_waits;
DROP TABLE admin_sessions;
DROP TABLE admin_users;

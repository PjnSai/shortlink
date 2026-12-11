-- Tables and sequences the migrator creates from now on are usable by the
-- app role, but the app role can never create, alter or drop them.

-- +goose Up
ALTER DEFAULT PRIVILEGES IN SCHEMA shortlink
    GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO shortlink_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA shortlink
    GRANT USAGE, SELECT ON SEQUENCES TO shortlink_app;

-- +goose Down
ALTER DEFAULT PRIVILEGES IN SCHEMA shortlink
    REVOKE SELECT, INSERT, UPDATE, DELETE ON TABLES FROM shortlink_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA shortlink
    REVOKE USAGE, SELECT ON SEQUENCES FROM shortlink_app;

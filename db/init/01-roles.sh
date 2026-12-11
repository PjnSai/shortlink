#!/bin/sh
# Runs once, the first time the Postgres container starts with an empty volume.
# Creates two roles: the migrator owns the schema, the app can only use it.

psql -v ON_ERROR_STOP=1 \
    --username "$POSTGRES_USER" \
    --dbname "$POSTGRES_DB" \
    -v migrator_pw="$SHORTLINK_MIGRATOR_PASSWORD" \
    -v app_pw="$SHORTLINK_APP_PASSWORD" <<'SQL'
CREATE ROLE shortlink_migrator LOGIN PASSWORD :'migrator_pw';
CREATE ROLE shortlink_app LOGIN PASSWORD :'app_pw';

REVOKE ALL ON DATABASE shortlink FROM PUBLIC;
GRANT CONNECT ON DATABASE shortlink TO shortlink_migrator, shortlink_app;

CREATE SCHEMA shortlink AUTHORIZATION shortlink_migrator;
GRANT USAGE ON SCHEMA shortlink TO shortlink_app;

ALTER ROLE shortlink_migrator SET search_path = shortlink;
ALTER ROLE shortlink_app SET search_path = shortlink;
SQL

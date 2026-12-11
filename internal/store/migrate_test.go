package store

import (
	"bytes"
	"context"
	"errors"
	"net/url"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/modules/postgres"
)

const (
	migratorPassword = "migrator-test"
	appPassword      = "app-test"
)

// startPostgres runs the same image and init script as docker-compose.yml.
func startPostgres(t *testing.T) (migratorURL, appURL string) {
	t.Helper()
	if testing.Short() {
		t.Skip("needs Docker; run without -short")
	}
	ctx := context.Background()

	ctr, err := postgres.Run(ctx, "postgres:18-alpine",
		postgres.WithDatabase("shortlink"),
		postgres.WithUsername("postgres"),
		postgres.WithPassword("postgres-test"),
		postgres.WithInitScripts("../../db/init/01-roles.sh"),
		testcontainers.WithEnv(map[string]string{
			"SHORTLINK_MIGRATOR_PASSWORD": migratorPassword,
			"SHORTLINK_APP_PASSWORD":      appPassword,
		}),
		postgres.BasicWaitStrategies(),
	)
	testcontainers.CleanupContainer(t, ctr)
	if err != nil {
		t.Fatalf("starting postgres: %v", err)
	}

	superURL, err := ctr.ConnectionString(ctx, "sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	return withUser(t, superURL, "shortlink_migrator", migratorPassword),
		withUser(t, superURL, "shortlink_app", appPassword)
}

func withUser(t *testing.T, raw, user, password string) string {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword(user, password)
	return u.String()
}

func connect(t *testing.T, databaseURL string) *pgx.Conn {
	t.Helper()
	conn, err := pgx.Connect(context.Background(), databaseURL)
	if err != nil {
		t.Fatalf("connecting: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close(context.Background()) })
	return conn
}

func mustExec(t *testing.T, conn *pgx.Conn, sql string) {
	t.Helper()
	if _, err := conn.Exec(context.Background(), sql); err != nil {
		t.Fatalf("%q: %v", sql, err)
	}
}

// wantDenied checks that Postgres refuses the statement with
// insufficient_privilege (42501), not some other error.
func wantDenied(t *testing.T, conn *pgx.Conn, sql string) {
	t.Helper()
	_, err := conn.Exec(context.Background(), sql)
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
		t.Fatalf("%q: want permission denied (42501), got %v", sql, err)
	}
}

func TestMigrationsAndRoles(t *testing.T) {
	migratorURL, appURL := startPostgres(t)
	ctx := context.Background()

	var out bytes.Buffer
	if err := Migrate(ctx, migratorURL, "up", &out); err != nil {
		t.Fatalf("migrate up: %v\n%s", err, out.String())
	}

	t.Run("running up twice is a no-op", func(t *testing.T) {
		out.Reset()
		if err := Migrate(ctx, migratorURL, "up", &out); err != nil {
			t.Fatalf("second migrate up: %v", err)
		}
		if !strings.Contains(out.String(), "nothing to apply") {
			t.Errorf("output = %q, want it to say nothing to apply", out.String())
		}
	})

	migrator := connect(t, migratorURL)
	app := connect(t, appURL)

	t.Run("app can use tables the migrator creates", func(t *testing.T) {
		mustExec(t, migrator, "CREATE TABLE grant_check (id int)")
		t.Cleanup(func() { _, _ = migrator.Exec(context.Background(), "DROP TABLE IF EXISTS grant_check") })

		mustExec(t, app, "INSERT INTO grant_check VALUES (1)")
		mustExec(t, app, "UPDATE grant_check SET id = 2")
		var n int
		if err := app.QueryRow(ctx, "SELECT count(*) FROM grant_check").Scan(&n); err != nil || n != 1 {
			t.Fatalf("select as app: n=%d err=%v", n, err)
		}
		mustExec(t, app, "DELETE FROM grant_check")
	})

	t.Run("app cannot change the schema", func(t *testing.T) {
		mustExec(t, migrator, "CREATE TABLE owned_by_migrator (id int)")
		t.Cleanup(func() { _, _ = migrator.Exec(context.Background(), "DROP TABLE IF EXISTS owned_by_migrator") })

		wantDenied(t, app, "CREATE TABLE sneaky (id int)")
		wantDenied(t, app, "DROP TABLE owned_by_migrator")
		wantDenied(t, app, "ALTER TABLE owned_by_migrator ADD COLUMN x int")
	})

	t.Run("app cannot read or edit migration history", func(t *testing.T) {
		wantDenied(t, app, "SELECT * FROM goose_db_version")
		wantDenied(t, app, "DELETE FROM goose_db_version")
	})

	t.Run("status lists applied migrations", func(t *testing.T) {
		out.Reset()
		if err := Migrate(ctx, migratorURL, "status", &out); err != nil {
			t.Fatalf("status: %v", err)
		}
		if !strings.Contains(out.String(), "00001_app_grants.sql") || !strings.Contains(out.String(), "applied") {
			t.Errorf("status output = %q", out.String())
		}
	})

	t.Run("down then up again", func(t *testing.T) {
		if err := Migrate(ctx, migratorURL, "down", &out); err != nil {
			t.Fatalf("down: %v", err)
		}
		if err := Migrate(ctx, migratorURL, "up", &out); err != nil {
			t.Fatalf("up after down: %v", err)
		}
	})

	t.Run("unknown command", func(t *testing.T) {
		if err := Migrate(ctx, migratorURL, "sideways", &out); err == nil {
			t.Error("expected an error for an unknown command")
		}
	})
}

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const validLimits = `
defaults:
  server:
    read_header_timeout: 5s
    read_timeout: 10s
    write_timeout: 10s
    idle_timeout: 60s
    shutdown_timeout: 10s
    max_header_bytes: 16384
  database:
    max_conns: 10
    max_conn_idle_time: 1m
    ready_check_timeout: 2s
production:
  server:
    write_timeout: 20s
  database:
    max_conns: 5
`

func fakeEnv(vars map[string]string) func(string) string {
	return func(key string) string { return vars[key] }
}

func writeLimits(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "limits.yaml")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadDefaults(t *testing.T) {
	cfg, err := load(fakeEnv(map[string]string{
		"DATABASE_URL": "postgres://app:secret@127.0.0.1:5532/shortlink?sslmode=disable",
		"LIMITS_FILE":  writeLimits(t, validLimits),
	}))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if cfg.Env != EnvLocal {
		t.Errorf("Env = %q, want %q", cfg.Env, EnvLocal)
	}
	if cfg.HTTPAddr != "127.0.0.1:8530" {
		t.Errorf("HTTPAddr = %q, want 127.0.0.1:8530", cfg.HTTPAddr)
	}
	if cfg.Limits.Server.WriteTimeout != 10*time.Second {
		t.Errorf("WriteTimeout = %v, want 10s", cfg.Limits.Server.WriteTimeout)
	}
	if cfg.Limits.Database.MaxConns != 10 {
		t.Errorf("MaxConns = %d, want 10", cfg.Limits.Database.MaxConns)
	}
}

func TestProductionOverridesOnlyWhatItSets(t *testing.T) {
	l, err := parseLimits([]byte(validLimits), EnvProduction)
	if err != nil {
		t.Fatalf("parseLimits: %v", err)
	}
	if l.Server.WriteTimeout != 20*time.Second {
		t.Errorf("WriteTimeout = %v, want the production value 20s", l.Server.WriteTimeout)
	}
	if l.Database.MaxConns != 5 {
		t.Errorf("MaxConns = %d, want the production value 5", l.Database.MaxConns)
	}
	if l.Server.ReadTimeout != 10*time.Second {
		t.Errorf("ReadTimeout = %v, want the default 10s kept", l.Server.ReadTimeout)
	}
	if l.Database.MaxConnIdleTime != time.Minute {
		t.Errorf("MaxConnIdleTime = %v, want the default 1m kept", l.Database.MaxConnIdleTime)
	}
}

func TestLocalIgnoresProductionSection(t *testing.T) {
	l, err := parseLimits([]byte(validLimits), EnvLocal)
	if err != nil {
		t.Fatalf("parseLimits: %v", err)
	}
	if l.Database.MaxConns != 10 {
		t.Errorf("MaxConns = %d, want 10", l.Database.MaxConns)
	}
}

func TestShippedLimitsFileLoads(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "config", "limits.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, env := range []string{EnvLocal, EnvProduction} {
		if _, err := parseLimits(data, env); err != nil {
			t.Errorf("config/limits.yaml with %s: %v", env, err)
		}
	}
}

func TestParseLimitsRejects(t *testing.T) {
	tests := []struct {
		name    string
		yaml    string
		wantErr string
	}{
		{"empty file", "", "empty"},
		{"no defaults", "production:\n  database:\n    max_conns: 5\n", "missing defaults"},
		{"unknown top-level key", validLimits + "staging: {}\n", "staging"},
		{"typo in a limit name", strings.Replace(validLimits, "read_timeout: 10s", "read_timout: 10s", 1), "read_timout"},
		{"bad duration", strings.Replace(validLimits, "idle_timeout: 60s", "idle_timeout: sixty", 1), "sixty"},
		{"zero timeout", strings.Replace(validLimits, "read_header_timeout: 5s", "read_header_timeout: 0s", 1), "server.read_header_timeout"},
		{"negative duration", strings.Replace(validLimits, "max_conn_idle_time: 1m", "max_conn_idle_time: -1m", 1), "database.max_conn_idle_time"},
		{"no connections", strings.Replace(validLimits, "max_conns: 10", "max_conns: 0", 1), "database.max_conns"},
		{"missing value", strings.Replace(validLimits, "    ready_check_timeout: 2s\n", "", 1), "database.ready_check_timeout"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := parseLimits([]byte(tt.yaml), EnvLocal)
			if err == nil {
				t.Fatal("expected an error, got nil")
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("error %q does not mention %q", err, tt.wantErr)
			}
		})
	}
}

func TestLoadRejectsBadEnvironment(t *testing.T) {
	limits := writeLimits(t, validLimits)
	tests := []struct {
		name    string
		vars    map[string]string
		wantErr string
	}{
		{
			name:    "missing database URL",
			vars:    map[string]string{"LIMITS_FILE": limits},
			wantErr: "DATABASE_URL is required",
		},
		{
			name:    "not a postgres URL",
			vars:    map[string]string{"LIMITS_FILE": limits, "DATABASE_URL": "mysql://u:p@host/db"},
			wantErr: "must be a postgres:// URL",
		},
		{
			name:    "unknown environment",
			vars:    map[string]string{"LIMITS_FILE": limits, "DATABASE_URL": "postgres://u:p@host/db", "SHORTLINK_ENV": "staging"},
			wantErr: "SHORTLINK_ENV",
		},
		{
			name:    "production without TLS",
			vars:    map[string]string{"LIMITS_FILE": limits, "DATABASE_URL": "postgres://u:p@host/db?sslmode=disable", "SHORTLINK_ENV": EnvProduction},
			wantErr: "sslmode=require",
		},
		{
			name:    "limits file missing",
			vars:    map[string]string{"LIMITS_FILE": filepath.Join(t.TempDir(), "nope.yaml"), "DATABASE_URL": "postgres://u:p@host/db"},
			wantErr: "reading limits file",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := load(fakeEnv(tt.vars))
			if err == nil {
				t.Fatal("expected an error, got nil")
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Errorf("error %q does not mention %q", err, tt.wantErr)
			}
		})
	}
}

func TestProductionAcceptsTLS(t *testing.T) {
	_, err := load(fakeEnv(map[string]string{
		"SHORTLINK_ENV": EnvProduction,
		"DATABASE_URL":  "postgres://u:p@host/db?sslmode=verify-full",
		"LIMITS_FILE":   writeLimits(t, validLimits),
	}))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
}

func TestErrorsNeverContainPassword(t *testing.T) {
	const password = "hunter2-very-secret"
	urls := []string{
		"postgres://app:" + password + "@host/db?sslmode=disable",
		"mysql://app:" + password + "@host/db",
		"postgres://app:" + password + "@[::1:bad/db",
	}
	for _, raw := range urls {
		_, err := load(fakeEnv(map[string]string{
			"SHORTLINK_ENV": EnvProduction,
			"DATABASE_URL":  raw,
			"LIMITS_FILE":   writeLimits(t, validLimits),
		}))
		if err == nil {
			t.Fatalf("expected an error for %q", raw)
		}
		if strings.Contains(err.Error(), password) {
			t.Errorf("error leaks the password: %v", err)
		}
	}
}

func TestMigrateURL(t *testing.T) {
	if _, err := migrateURL(fakeEnv(nil)); err == nil || !strings.Contains(err.Error(), "MIGRATE_DATABASE_URL is required") {
		t.Errorf("missing URL: got %v", err)
	}
	got, err := migrateURL(fakeEnv(map[string]string{"MIGRATE_DATABASE_URL": "postgres://m:p@host/db"}))
	if err != nil || got != "postgres://m:p@host/db" {
		t.Errorf("valid URL: got %q, %v", got, err)
	}
}

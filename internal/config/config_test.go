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
  http:
    max_body_bytes: 4096
  links:
    max_url_length: 2048
    create_attempts: 5
  database:
    max_conns: 10
    max_conn_idle_time: 1m
    ready_check_timeout: 2s
  cache:
    l1_entries: 100
    l1_ttl: 5m
    not_found_ttl: 60s
    redis_ttl: 24h
    redis_timeout: 50ms
    breaker_failures: 5
    breaker_cooldown: 30s
  clicks:
    buffer: 100
    flush_interval: 2s
    flush_timeout: 5s
    retry_max_wait: 1m
    max_pending: 1000
    dedupe_window: 30s
    dedupe_entries: 100
    referrers_per_day: 50
production:
  server:
    write_timeout: 20s
  database:
    max_conns: 5
`

// 64 hex characters, the shortest key accepted.
const testCodegenKey = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"

// fakeEnv adds a valid CODEGEN_KEY and REDIS_URL unless the test sets them.
func fakeEnv(vars map[string]string) func(string) string {
	return func(key string) string {
		if v, ok := vars[key]; ok {
			return v
		}
		switch key {
		case "CODEGEN_KEY":
			return testCodegenKey
		case "REDIS_URL":
			return "rediss://default:pw@127.0.0.1:6530/0"
		}
		return ""
	}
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
		{"zero body limit", strings.Replace(validLimits, "max_body_bytes: 4096", "max_body_bytes: 0", 1), "http.max_body_bytes"},
		{"url length over the database limit", strings.Replace(validLimits, "max_url_length: 2048", "max_url_length: 4096", 1), "links.max_url_length"},
		{"no create attempts", strings.Replace(validLimits, "create_attempts: 5", "create_attempts: 0", 1), "links.create_attempts"},
		{"empty memory cache", strings.Replace(validLimits, "l1_entries: 100", "l1_entries: 0", 1), "cache.l1_entries"},
		{"no redis timeout", strings.Replace(validLimits, "redis_timeout: 50ms", "redis_timeout: 0s", 1), "cache.redis_timeout"},
		{"breaker that never opens", strings.Replace(validLimits, "breaker_failures: 5", "breaker_failures: 0", 1), "cache.breaker_failures"},
		{"no click buffer", strings.Replace(validLimits, "buffer: 100", "buffer: 0", 1), "clicks.buffer"},
		{"no flush interval", strings.Replace(validLimits, "flush_interval: 2s", "flush_interval: 0s", 1), "clicks.flush_interval"},
		{"retry wait shorter than a flush", strings.Replace(validLimits, "retry_max_wait: 1m", "retry_max_wait: 1s", 1), "clicks.retry_max_wait"},
		{"no pending room", strings.Replace(validLimits, "max_pending: 1000", "max_pending: 0", 1), "clicks.max_pending"},
		{"no repeat window", strings.Replace(validLimits, "dedupe_window: 30s", "dedupe_window: 0s", 1), "clicks.dedupe_window"},
		{"no referrers", strings.Replace(validLimits, "referrers_per_day: 50", "referrers_per_day: 0", 1), "clicks.referrers_per_day"},
		{"missing clicks section", validLimits[:strings.Index(validLimits, "  clicks:")] + validLimits[strings.Index(validLimits, "production:"):], "clicks.buffer"},
		{"missing cache section", validLimits[:strings.Index(validLimits, "  cache:")] + validLimits[strings.Index(validLimits, "production:"):], "cache.l1_entries"},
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
		"SHORTLINK_ENV":   EnvProduction,
		"DATABASE_URL":    "postgres://u:p@host/db?sslmode=verify-full",
		"PUBLIC_BASE_URL": "https://sho.rt",
		"LIMITS_FILE":     writeLimits(t, validLimits),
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

func TestLoadNewLinkSettings(t *testing.T) {
	cfg, err := load(fakeEnv(map[string]string{
		"DATABASE_URL": "postgres://u:p@host/db",
		"LIMITS_FILE":  writeLimits(t, validLimits),
	}))
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if len(cfg.CodegenKey) != 32 || cfg.CodegenKey[31] != 0x1f {
		t.Errorf("CodegenKey not decoded from hex: %x", cfg.CodegenKey)
	}
	if cfg.PublicBaseURL != "http://localhost:8530" || cfg.PublicHost != "localhost" {
		t.Errorf("base URL = %q host = %q", cfg.PublicBaseURL, cfg.PublicHost)
	}
	if cfg.BlocklistFile != "config/blocked-domains.txt" {
		t.Errorf("BlocklistFile = %q", cfg.BlocklistFile)
	}
	if cfg.Limits.HTTP.MaxBodyBytes != 4096 || cfg.Limits.Links.MaxURLLength != 2048 || cfg.Limits.Links.CreateAttempts != 5 {
		t.Errorf("link limits = %+v %+v", cfg.Limits.HTTP, cfg.Limits.Links)
	}
}

func TestPublicBaseURL(t *testing.T) {
	tests := []struct {
		raw, env  string
		wantBase  string
		wantHost  string
		wantError string
	}{
		{"https://Sho.RT/", EnvProduction, "https://sho.rt", "sho.rt", ""},
		{"http://127.0.0.1:8530", EnvLocal, "http://127.0.0.1:8530", "127.0.0.1", ""},
		{"", EnvProduction, "", "", "required in production"},
		{"http://sho.rt", EnvProduction, "", "", "https in production"},
		{"ftp://sho.rt", EnvLocal, "", "", "no path"},
		{"https://sho.rt/app", EnvLocal, "", "", "no path"},
		{"https://sho.rt/?x=1", EnvLocal, "", "", "no path"},
		{"https://user@sho.rt", EnvLocal, "", "", "no path"},
		{"sho.rt", EnvLocal, "", "", "no path"},
	}
	for _, tt := range tests {
		t.Run(tt.raw+" "+tt.env, func(t *testing.T) {
			base, host, err := parseBaseURL(tt.raw, tt.env)
			if tt.wantError != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantError) {
					t.Fatalf("error = %v, want one mentioning %q", err, tt.wantError)
				}
				return
			}
			if err != nil || base != tt.wantBase || host != tt.wantHost {
				t.Errorf("got %q %q %v", base, host, err)
			}
		})
	}
}

func TestCodegenKeyRules(t *testing.T) {
	const oddHex = "a1b2c3d4e5f6"
	tests := []struct {
		name, key, wantErr string
	}{
		{"missing", "", "CODEGEN_KEY is required"},
		{"not hex", strings.Repeat("zz", 32), "must be hex"},
		{"too short", strings.Repeat("ab", 31), "at least 64 hex characters"},
		{"odd length", oddHex + "f", "must be hex"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := load(fakeEnv(map[string]string{
				"DATABASE_URL": "postgres://u:p@host/db",
				"LIMITS_FILE":  writeLimits(t, validLimits),
				"CODEGEN_KEY":  tt.key,
			}))
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error = %v, want one mentioning %q", err, tt.wantErr)
			}
			if tt.key != "" && strings.Contains(err.Error(), tt.key) {
				t.Errorf("error leaks the key: %v", err)
			}
		})
	}
}

func TestRedisSettings(t *testing.T) {
	const password = "redis-pw-not-for-logs"
	tests := []struct {
		name, env, url, wantErr string
	}{
		{"missing", EnvLocal, "", "REDIS_URL is required"},
		{"wrong scheme", EnvLocal, "http://u:" + password + "@host:6379", "redis:// or rediss://"},
		{"no host", EnvLocal, "redis://", "redis:// or rediss://"},
		{"plain redis in production", EnvProduction, "redis://default:" + password + "@host:6379", "rediss://"},
		{"local plain redis", EnvLocal, "redis://:" + password + "@127.0.0.1:6530/0", ""},
		{"production with TLS", EnvProduction, "rediss://default:" + password + "@host:6379", ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			vars := map[string]string{
				"SHORTLINK_ENV": tt.env,
				"DATABASE_URL":  "postgres://u:p@host/db?sslmode=require",
				"LIMITS_FILE":   writeLimits(t, validLimits),
				"REDIS_URL":     tt.url,
			}
			if tt.env == EnvProduction {
				vars["PUBLIC_BASE_URL"] = "https://sho.rt"
			}
			cfg, err := load(fakeEnv(vars))
			if tt.wantErr == "" {
				if err != nil || cfg.RedisURL != tt.url {
					t.Fatalf("got %v, RedisURL kept = %v", err, cfg.RedisURL == tt.url)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error = %v, want one mentioning %q", err, tt.wantErr)
			}
			if strings.Contains(err.Error(), password) {
				t.Errorf("error leaks the password: %v", err)
			}
		})
	}
}

func TestCacheSwitch(t *testing.T) {
	tests := []struct {
		raw     string
		want    bool
		wantErr bool
	}{
		{"", true, false},
		{"true", true, false},
		{"false", false, false},
		{"off", false, true},
		{"FALSE", false, true},
	}
	for _, tt := range tests {
		t.Run(tt.raw, func(t *testing.T) {
			cfg, err := load(fakeEnv(map[string]string{
				"DATABASE_URL":  "postgres://u:p@host/db",
				"LIMITS_FILE":   writeLimits(t, validLimits),
				"CACHE_ENABLED": tt.raw,
			}))
			if tt.wantErr {
				if err == nil || !strings.Contains(err.Error(), "CACHE_ENABLED") {
					t.Fatalf("error = %v, want one about CACHE_ENABLED", err)
				}
				return
			}
			if err != nil || cfg.CacheEnabled != tt.want {
				t.Fatalf("CacheEnabled = %v, err = %v, want %v", cfg.CacheEnabled, err, tt.want)
			}
		})
	}
}

func TestProductionShrinksMemoryCache(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "config", "limits.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	local, err := parseLimits(data, EnvLocal)
	if err != nil {
		t.Fatal(err)
	}
	prod, err := parseLimits(data, EnvProduction)
	if err != nil {
		t.Fatal(err)
	}
	if prod.Cache.L1Entries >= local.Cache.L1Entries {
		t.Errorf("production l1_entries = %d, want fewer than local %d", prod.Cache.L1Entries, local.Cache.L1Entries)
	}
	if prod.Cache.RedisTimeout != local.Cache.RedisTimeout {
		t.Errorf("production changed redis_timeout without saying so")
	}
}

func TestShippedClickLimits(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "config", "limits.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	local, err := parseLimits(data, EnvLocal)
	if err != nil {
		t.Fatal(err)
	}
	prod, err := parseLimits(data, EnvProduction)
	if err != nil {
		t.Fatal(err)
	}
	if local.Clicks.FlushInterval != 2*time.Second || local.Clicks.DedupeWindow != 30*time.Second {
		t.Errorf("flush %v, repeat window %v; the spec says 2s and 30s", local.Clicks.FlushInterval, local.Clicks.DedupeWindow)
	}
	if prod.Clicks.DedupeEntries >= local.Clicks.DedupeEntries {
		t.Errorf("production dedupe_entries = %d, want fewer than local %d", prod.Clicks.DedupeEntries, local.Clicks.DedupeEntries)
	}
	if prod.Clicks.MaxPending != local.Clicks.MaxPending {
		t.Errorf("production changed max_pending without saying so")
	}
}

func TestPreviewBotsFileSetting(t *testing.T) {
	base := map[string]string{
		"DATABASE_URL": "postgres://app:pw@127.0.0.1:5532/shortlink?sslmode=disable",
		"LIMITS_FILE":  writeLimits(t, validLimits),
	}
	cfg, err := load(fakeEnv(base))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.PreviewBotsFile != "config/preview-bots.txt" {
		t.Errorf("default PreviewBotsFile = %q", cfg.PreviewBotsFile)
	}
	base["PREVIEW_BOTS_FILE"] = "/etc/shortlink/bots.txt"
	cfg, err = load(fakeEnv(base))
	if err != nil || cfg.PreviewBotsFile != "/etc/shortlink/bots.txt" {
		t.Errorf("PreviewBotsFile = %q, err %v", cfg.PreviewBotsFile, err)
	}
}

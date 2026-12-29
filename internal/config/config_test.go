package config

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/PjnSai/shortlink/internal/limits"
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
    create_timeout: 4s
    daily_cap: 10000
    stored_cap: 100000
    expire_after: 0s
    never_issued_margin: 10000
    never_issued_retry: 1m
    key_check_timeout: 30s
    key_check_wait: 3s
  manage:
    stats_days: 30
    top_referrers: 10
  invites:
    default_uses: 20
    expire_after: 720h
    mode_cache: 10s
    mode_timeout: 2s
  admin:
    session_idle: 30m
    session_max: 8h
    session_touch: 1m
    argon2_memory_kib: 19456
    argon2_passes: 2
    argon2_lanes: 1
    max_password_checks: 2
    save_timeout: 5s
    wait_steps:
      - {wrong: 5, wait: 15m}
      - {wrong: 1, wait: 25h}
    block_after: 50
    block_for: 721h
    close_after_codes: 51
    visitor_retention: 169h
    max_visitors: 9999
    wait_entries_per_day: 200
    audit_page_size: 100
    list_page_size: 50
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
    redis_max_conns: 10
    lookup_timeout: 5s
    delete_timeout: 5s
    change_marker: 60s
    clear_again_after: 6s
    clear_retry: 10s
    clear_batch: 100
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
    new_referrers_per_day: 50000
  rate_limits:
    create:
      burst: 10
      every: 1m
    redirect:
      burst: 120
      every: 100ms
    manage:
      burst: 11
      every: 1s
    admin:
      burst: 21
      every: 1s
    idle_after: 10m
    max_clients: 1000
  cleanup:
    interval: 1h
    timeout: 1m
    batch_size: 1000
    expired_grace: 168h
    creator_hash_retention: 720h
    counter_retention: 720h
    invite_label_retention: 2160h
    disabled_retention: 2160h
    deleted_retention: 2160h
    unblocked_retention: 2160h
    idempotency_retention: 24h
production:
  server:
    write_timeout: 20s
  database:
    max_conns: 5
  links:
    daily_cap: 200
    expire_after: 720h
  rate_limits:
    create:
      burst: 3
      every: 6m
`

// 64 hex characters, the shortest key accepted.
const (
	testCodegenKey = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
	testIPHashKey  = "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff000102030405060708090a0b0c0d0e0f"
	testAdminHex   = "101112131415161718191a1b1c1d1e1f000102030405060708090a0b0c0d0e0f"
)

// fakeEnv adds a valid CODEGEN_KEY, IP_HASH_KEY, ADMIN_KEY and REDIS_URL, and
// TRUST_PROXY_HOPS=1, unless the test sets them.
func fakeEnv(vars map[string]string) func(string) string {
	return func(key string) string {
		if v, ok := vars[key]; ok {
			return v
		}
		switch key {
		case "CODEGEN_KEY":
			return testCodegenKey
		case "IP_HASH_KEY":
			return testIPHashKey
		case "ADMIN_KEY":
			return testAdminHex
		case "TRUST_PROXY_HOPS":
			return "1"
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
		{"no redis connections", strings.Replace(validLimits, "redis_max_conns: 10", "redis_max_conns: 0", 1), "cache.redis_max_conns"},
		{"no lookup timeout", strings.Replace(validLimits, "lookup_timeout: 5s", "lookup_timeout: 0s", 1), "cache.lookup_timeout"},
		{"no delete timeout", strings.Replace(validLimits, "delete_timeout: 5s", "delete_timeout: 0s", 1), "cache.delete_timeout"},
		{"change marker too short", strings.Replace(validLimits, "change_marker: 60s", "change_marker: 19s", 1), "cache.change_marker"},
		{"clears again too soon", strings.Replace(validLimits, "clear_again_after: 6s", "clear_again_after: 5050ms", 1), "cache.clear_again_after must be longer"},
		{"clears again after shutdown", strings.Replace(validLimits, "clear_again_after: 6s", "clear_again_after: 1m", 1), "cache.clear_again_after must be shorter"},
		{"no clear retry", strings.Replace(validLimits, "clear_retry: 10s", "clear_retry: 0s", 1), "cache.clear_retry"},
		{"no key check timeout", strings.Replace(validLimits, "key_check_timeout: 30s", "key_check_timeout: 0s", 1), "links.key_check_timeout"},
		{"key check wait too long", strings.Replace(validLimits, "key_check_wait: 3s", "key_check_wait: 4s", 1), "links.key_check_wait"},
		{"no create timeout", strings.Replace(validLimits, "create_timeout: 4s", "create_timeout: 0s", 1), "links.create_timeout"},
		{"create timeout too long", strings.Replace(validLimits, "create_timeout: 4s", "create_timeout: 10s", 1), "links.create_timeout"},
		{"no redis timeout", strings.Replace(validLimits, "redis_timeout: 50ms", "redis_timeout: 0s", 1), "cache.redis_timeout"},
		{"breaker that never opens", strings.Replace(validLimits, "breaker_failures: 5", "breaker_failures: 0", 1), "cache.breaker_failures"},
		{"no click buffer", strings.Replace(validLimits, "buffer: 100", "buffer: 0", 1), "clicks.buffer"},
		{"no flush interval", strings.Replace(validLimits, "flush_interval: 2s", "flush_interval: 0s", 1), "clicks.flush_interval"},
		{"retry wait shorter than a flush", strings.Replace(validLimits, "retry_max_wait: 1m", "retry_max_wait: 1s", 1), "clicks.retry_max_wait"},
		{"no pending room", strings.Replace(validLimits, "max_pending: 1000", "max_pending: 0", 1), "clicks.max_pending"},
		{"no repeat window", strings.Replace(validLimits, "dedupe_window: 30s", "dedupe_window: 0s", 1), "clicks.dedupe_window"},
		{"no referrers", strings.Replace(validLimits, "referrers_per_day: 50", "referrers_per_day: 0", 1), "clicks.referrers_per_day"},
		{"missing clicks section", validLimits[:strings.Index(validLimits, "  clicks:")] + validLimits[strings.Index(validLimits, "production:"):], "clicks.buffer"},
		{"no daily cap", strings.Replace(validLimits, "daily_cap: 10000", "daily_cap: 0", 1), "links.daily_cap"},
		{"no stored cap", strings.Replace(validLimits, "stored_cap: 100000", "stored_cap: 0", 1), "links.stored_cap"},
		{"negative expiry", strings.Replace(validLimits, "expire_after: 0s", "expire_after: -1h", 1), "links.expire_after"},
		{"no new referrers", strings.Replace(validLimits, "new_referrers_per_day: 50000", "new_referrers_per_day: 0", 1), "clicks.new_referrers_per_day"},
		{"no create burst", strings.Replace(validLimits, "burst: 10\n", "burst: 0\n", 1), "rate_limits.create.burst"},
		{"no redirect interval", strings.Replace(validLimits, "every: 100ms", "every: 0s", 1), "rate_limits.redirect.every"},
		{"no idle time", strings.Replace(validLimits, "idle_after: 10m", "idle_after: 0s", 1), "rate_limits.idle_after"},
		{"no visitors tracked", strings.Replace(validLimits, "max_clients: 1000", "max_clients: 0", 1), "rate_limits.max_clients"},
		{"no cleanup interval", strings.Replace(validLimits, "interval: 1h", "interval: 0s", 1), "cleanup.interval"},
		{"no cleanup batch", strings.Replace(validLimits, "batch_size: 1000", "batch_size: 0", 1), "cleanup.batch_size"},
		{"no hash retention", strings.Replace(validLimits, "creator_hash_retention: 720h", "creator_hash_retention: 0s", 1), "cleanup.creator_hash_retention"},
		{"missing rate limits", validLimits[:strings.Index(validLimits, "  rate_limits:")] + validLimits[strings.Index(validLimits, "  cleanup:"):], "rate_limits.create.burst"},
		{"missing cleanup", validLimits[:strings.Index(validLimits, "  cleanup:")] + validLimits[strings.Index(validLimits, "production:"):], "cleanup.interval"},
		{"no never-issued margin", strings.Replace(validLimits, "never_issued_margin: 10000", "never_issued_margin: 0", 1), "links.never_issued_margin"},
		{"no never-issued retry", strings.Replace(validLimits, "never_issued_retry: 1m", "never_issued_retry: 0s", 1), "links.never_issued_retry"},
		{"no stats days", strings.Replace(validLimits, "stats_days: 30", "stats_days: 0", 1), "manage.stats_days"},
		{"no top referrers", strings.Replace(validLimits, "top_referrers: 10", "top_referrers: 0", 1), "manage.top_referrers"},
		{"no invite uses", strings.Replace(validLimits, "default_uses: 20", "default_uses: 0", 1), "invites.default_uses"},
		{"invites that never expire", strings.Replace(validLimits, "expire_after: 720h", "expire_after: 0s", 1), "invites.expire_after"},
		{"no invite mode cache", strings.Replace(validLimits, "mode_cache: 10s", "mode_cache: 0s", 1), "invites.mode_cache"},
		{"no invite mode timeout", strings.Replace(validLimits, "mode_timeout: 2s", "mode_timeout: 0s", 1), "invites.mode_timeout"},
		{"no manage burst", strings.Replace(validLimits, "burst: 11", "burst: 0", 1), "rate_limits.manage.burst"},
		{"invites that last too long", strings.Replace(validLimits, "expire_after: 720h", "expire_after: 8761h", 1), "invites.expire_after can be at most"},
		{"no admin burst", strings.Replace(validLimits, "burst: 21", "burst: 0", 1), "rate_limits.admin.burst"},
		{"no label retention", strings.Replace(validLimits, "invite_label_retention: 2160h", "invite_label_retention: 0s", 1), "cleanup.invite_label_retention"},
		{"no session touch", strings.Replace(validLimits, "session_touch: 1m", "session_touch: 0s", 1), "admin.session_touch"},
		{"idle time shorter than touch", strings.Replace(validLimits, "session_idle: 30m", "session_idle: 30s", 1), "admin.session_idle"},
		{"session shorter than idle time", strings.Replace(validLimits, "session_max: 8h", "session_max: 20m", 1), "admin.session_max"},
		{"weak argon2 memory", strings.Replace(validLimits, "argon2_memory_kib: 19456", "argon2_memory_kib: 19455", 1), "admin.argon2_memory_kib"},
		{"weak argon2 passes", strings.Replace(validLimits, "argon2_passes: 2", "argon2_passes: 1", 1), "admin.argon2_passes"},
		{"no argon2 lanes", strings.Replace(validLimits, "argon2_lanes: 1", "argon2_lanes: 0", 1), "admin.argon2_lanes"},
		{"no password checks", strings.Replace(validLimits, "max_password_checks: 2", "max_password_checks: 0", 1), "admin.max_password_checks"},
		{"no save timeout", strings.Replace(validLimits, "save_timeout: 5s", "save_timeout: 0s", 1), "admin.save_timeout"},
		{"empty wait step", strings.Replace(validLimits, "{wrong: 5, wait: 15m}", "{wrong: 0, wait: 15m}", 1), "admin.wait_steps need"},
		{"waits that get shorter", strings.Replace(validLimits, "{wrong: 5, wait: 15m}", "{wrong: 5, wait: 26h}", 1), "admin.wait_steps can't get shorter"},
		{"no wait steps", strings.Replace(validLimits, "    wait_steps:\n      - {wrong: 5, wait: 15m}\n      - {wrong: 1, wait: 25h}\n", "", 1), "admin.wait_steps must have"},
		{"never blocks", strings.Replace(validLimits, "block_after: 50", "block_after: 0", 1), "admin.block_after"},
		{"block shorter than a wait", strings.Replace(validLimits, "block_for: 721h", "block_for: 24h", 1), "admin.block_for"},
		{"never closes", strings.Replace(validLimits, "close_after_codes: 51", "close_after_codes: 0", 1), "admin.close_after_codes"},
		{"waits forgotten before they end", strings.Replace(validLimits, "visitor_retention: 169h", "visitor_retention: 25h", 1), "admin.visitor_retention"},
		{"no visitors kept", strings.Replace(validLimits, "max_visitors: 9999", "max_visitors: 0", 1), "admin.max_visitors"},
		{"no wait entries", strings.Replace(validLimits, "wait_entries_per_day: 200", "wait_entries_per_day: 0", 1), "admin.wait_entries_per_day"},
		{"link pages too big", strings.Replace(validLimits, "list_page_size: 50", "list_page_size: 101", 1), "admin.list_page_size"},
		{"no clear batch", strings.Replace(validLimits, "clear_batch: 100", "clear_batch: 0", 1), "cache.clear_batch"},
		{"no disabled retention", strings.Replace(validLimits, "disabled_retention: 2160h", "disabled_retention: 0s", 1), "cleanup.disabled_retention"},
		{"disabled links kept past the longest hold", strings.Replace(validLimits, "disabled_retention: 2160h", "disabled_retention: 8760h", 1), "cleanup.disabled_retention"},
		{"deleted records gone before redis copies", strings.Replace(validLimits, "deleted_retention: 2160h", "deleted_retention: 24h", 1), "cleanup.deleted_retention"},
		{"no idempotency retention", strings.Replace(validLimits, "idempotency_retention: 24h", "idempotency_retention: 0s", 1), "cleanup.idempotency_retention"},
		{"keys kept longer than expired links", strings.Replace(validLimits, "idempotency_retention: 24h", "idempotency_retention: 169h", 1), "cleanup.idempotency_retention"},
		{"keys kept longer than disabled links", strings.Replace(strings.Replace(validLimits, "expired_grace: 168h", "expired_grace: 9000h", 1), "idempotency_retention: 24h", "idempotency_retention: 2161h", 1), "cleanup.idempotency_retention"},
		{"no unblocked retention", strings.Replace(validLimits, "unblocked_retention: 2160h", "unblocked_retention: 0s", 1), "cleanup.unblocked_retention"},
		{"audit pages too big", strings.Replace(validLimits, "audit_page_size: 100", "audit_page_size: 101", 1), "admin.audit_page_size"},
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

func TestNewLimitsLoadAndProductionTightensThem(t *testing.T) {
	local, err := parseLimits([]byte(validLimits), EnvLocal)
	if err != nil {
		t.Fatal(err)
	}
	if local.Links.DailyCap != 10000 || local.Links.ExpireAfter != 0 || local.Rate.Create.Burst != 10 || local.Clicks.NewReferrersPerDay != 50000 {
		t.Errorf("local limits = %+v %+v", local.Links, local.Rate)
	}

	prod, err := parseLimits([]byte(validLimits), EnvProduction)
	if err != nil {
		t.Fatal(err)
	}
	if prod.Links.DailyCap != 200 || prod.Links.ExpireAfter != 720*time.Hour {
		t.Errorf("production links = %+v", prod.Links)
	}
	if prod.Links.StoredCap != 100000 {
		t.Errorf("StoredCap = %d, want the default kept", prod.Links.StoredCap)
	}
	if prod.Rate.Create != (Bucket{Burst: 3, Every: 6 * time.Minute}) {
		t.Errorf("production create bucket = %+v", prod.Rate.Create)
	}
	if prod.Rate.Redirect != (Bucket{Burst: 120, Every: 100 * time.Millisecond}) {
		t.Errorf("redirect bucket = %+v, want the default kept", prod.Rate.Redirect)
	}
}

func TestShippedProductionLimits(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "config", "limits.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	l, err := parseLimits(data, EnvProduction)
	if err != nil {
		t.Fatal(err)
	}
	// These are what the free-tier maths in the design was worked out with.
	if l.Links.DailyCap != 200 || l.Links.StoredCap != 20000 || l.Links.ExpireAfter != 720*time.Hour {
		t.Errorf("production link caps = %+v", l.Links)
	}
	if l.Clicks.NewReferrersPerDay != 5000 {
		t.Errorf("production new_referrers_per_day = %d, want 5000", l.Clicks.NewReferrersPerDay)
	}
	if l.Rate.Create != (Bucket{Burst: 3, Every: 6 * time.Minute}) || l.Rate.Redirect != (Bucket{Burst: 60, Every: 500 * time.Millisecond}) {
		t.Errorf("production buckets = %+v", l.Rate)
	}
}

func TestIPHashKeyRules(t *testing.T) {
	tests := []struct {
		name, key, wantErr string
	}{
		{"missing", "", "IP_HASH_KEY is required"},
		{"not hex", strings.Repeat("zz", 32), "IP_HASH_KEY must be hex"},
		{"too short", strings.Repeat("cd", 31), "IP_HASH_KEY must be at least 64 hex characters"},
		{"same as the codegen key", testCodegenKey, "must be different from CODEGEN_KEY"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := load(fakeEnv(map[string]string{
				"DATABASE_URL": "postgres://u:p@host/db",
				"LIMITS_FILE":  writeLimits(t, validLimits),
				"IP_HASH_KEY":  tt.key,
			}))
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error = %v, want one mentioning %q", err, tt.wantErr)
			}
			if tt.key != "" && strings.Contains(err.Error(), tt.key) {
				t.Errorf("error leaks the key: %v", err)
			}
		})
	}

	cfg, err := load(fakeEnv(map[string]string{
		"DATABASE_URL": "postgres://u:p@host/db",
		"LIMITS_FILE":  writeLimits(t, validLimits),
	}))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.IPHashKey) != 32 || cfg.IPHashKey[0] != 0xf0 {
		t.Errorf("IPHashKey not decoded from hex: %x", cfg.IPHashKey)
	}
}

func TestTrustProxyHops(t *testing.T) {
	tests := []struct {
		name, env, raw string
		want           int
		wantErr        string
	}{
		{"local default is no proxy", EnvLocal, "", 0, ""},
		{"local with one proxy", EnvLocal, "1", 1, ""},
		{"production must say", EnvProduction, "", 0, "TRUST_PROXY_HOPS is required in production"},
		{"production with one proxy", EnvProduction, "1", 1, ""},
		{"negative", EnvLocal, "-1", 0, "whole number from 0 to 5"},
		{"too many", EnvLocal, "6", 0, "whole number from 0 to 5"},
		{"not a number", EnvLocal, "one", 0, "whole number from 0 to 5"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			vars := map[string]string{
				"SHORTLINK_ENV":    tt.env,
				"DATABASE_URL":     "postgres://u:p@host/db?sslmode=require",
				"LIMITS_FILE":      writeLimits(t, validLimits),
				"TRUST_PROXY_HOPS": tt.raw,
			}
			if tt.env == EnvProduction {
				vars["PUBLIC_BASE_URL"] = "https://sho.rt"
			}
			cfg, err := load(fakeEnv(vars))
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("error = %v, want one mentioning %q", err, tt.wantErr)
				}
				return
			}
			if err != nil || cfg.TrustProxyHops != tt.want {
				t.Errorf("got %d, %v; want %d", cfg.TrustProxyHops, err, tt.want)
			}
		})
	}
}

func TestProxyHopLimitsMatch(t *testing.T) {
	if MaxProxyHops != limits.MaxProxyHops {
		t.Errorf("config.MaxProxyHops = %d, limits.MaxProxyHops = %d", MaxProxyHops, limits.MaxProxyHops)
	}
}

func TestShippedManageAndInviteLimits(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "config", "limits.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	for env, manage := range map[string]Bucket{
		EnvLocal:      {Burst: 10, Every: time.Second},
		EnvProduction: {Burst: 5, Every: 3 * time.Second},
	} {
		l, err := parseLimits(data, env)
		if err != nil {
			t.Fatal(err)
		}
		if l.Rate.Manage != manage {
			t.Errorf("%s: manage bucket = %+v, want %+v", env, l.Rate.Manage, manage)
		}
		if l.Links.NeverIssuedMargin != 10000 || l.Invites.ModeCache != 10*time.Second || l.Invites.DefaultUses != 20 || l.Invites.ExpireAfter != 720*time.Hour {
			t.Errorf("%s: %+v %+v", env, l.Links, l.Invites)
		}
	}
}

func TestCommandsOnlyNeedTheDatabase(t *testing.T) {
	vars := map[string]string{"DATABASE_URL": "postgres://u:p@host/db", "LIMITS_FILE": writeLimits(t, validLimits)}
	getenv := func(key string) string { return vars[key] }
	cfg, err := loadForCommands(getenv)
	if err != nil || cfg.DatabaseURL != vars["DATABASE_URL"] || cfg.Limits.Invites.DefaultUses != 20 {
		t.Fatalf("got %+v, %v", cfg.Limits.Invites, err)
	}

	// The TLS rule still applies when pointed at the live database.
	vars["SHORTLINK_ENV"] = EnvProduction
	if _, err := loadForCommands(getenv); err == nil || !strings.Contains(err.Error(), "sslmode=require") {
		t.Errorf("production without TLS: error = %v", err)
	}
	delete(vars, "DATABASE_URL")
	if _, err := loadForCommands(getenv); err == nil || !strings.Contains(err.Error(), "DATABASE_URL is required") {
		t.Errorf("no database URL: error = %v", err)
	}
}

func TestAdminKeyRules(t *testing.T) {
	tests := []struct {
		name, key, wantErr string
	}{
		{"missing", "", "ADMIN_KEY is required"},
		{"not hex", strings.Repeat("zz", 32), "ADMIN_KEY must be hex"},
		{"too short", strings.Repeat("cd", 31), "ADMIN_KEY must be at least 64 hex characters"},
		{"same as the codegen key", testCodegenKey, "must be different from CODEGEN_KEY"},
		{"same as the IP hash key, in capitals", strings.ToUpper(testIPHashKey), "must be different from IP_HASH_KEY"},
	}
	loaders := map[string]func(func(string) string) (Config, error){"serve": load, "admin commands": loadForAdmin}
	for name, loader := range loaders {
		vars := map[string]string{
			"DATABASE_URL":         "postgres://u:p@host/db",
			"MIGRATE_DATABASE_URL": "postgres://owner:p@host/db",
			"LIMITS_FILE":          writeLimits(t, validLimits),
		}
		cfg, err := loader(fakeEnv(vars))
		if err != nil || len(cfg.AdminKey) != 32 || cfg.AdminKey[0] != 0x10 {
			t.Errorf("%s: AdminKey = %x, %v", name, cfg.AdminKey, err)
		}
		for _, tt := range tests {
			t.Run(name+", "+tt.name, func(t *testing.T) {
				vars["ADMIN_KEY"] = tt.key
				_, err := loader(fakeEnv(vars))
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("error = %v, want one mentioning %q", err, tt.wantErr)
				}
				if tt.key != "" && strings.Contains(err.Error(), tt.key) {
					t.Errorf("error leaks the key: %v", err)
				}
			})
		}
	}
}

func TestAdminCommandsUseTheOwnerRole(t *testing.T) {
	vars := map[string]string{"DATABASE_URL": "postgres://app:p@host/db", "LIMITS_FILE": writeLimits(t, validLimits)}
	if _, err := loadForAdmin(fakeEnv(vars)); err == nil || !strings.Contains(err.Error(), "MIGRATE_DATABASE_URL is required") {
		t.Errorf("without the owner's URL: error = %v", err)
	}
	vars["MIGRATE_DATABASE_URL"] = "postgres://owner:p@host/db"
	cfg, err := loadForAdmin(fakeEnv(vars))
	if err != nil || cfg.DatabaseURL != vars["MIGRATE_DATABASE_URL"] {
		t.Errorf("DatabaseURL = %q, %v", cfg.DatabaseURL, err)
	}
	vars["SHORTLINK_ENV"] = EnvProduction
	if _, err := loadForAdmin(fakeEnv(vars)); err == nil || !strings.Contains(err.Error(), "sslmode=require") {
		t.Errorf("production without TLS: error = %v", err)
	}
}

func TestShippedAdminLimits(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "config", "limits.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	want := []WaitStep{
		{5, 15 * time.Minute}, {3, 30 * time.Minute}, {3, time.Hour}, {3, 2 * time.Hour},
		{2, 4 * time.Hour}, {1, 8 * time.Hour}, {1, 16 * time.Hour}, {1, 24 * time.Hour},
	}
	for _, env := range []string{EnvLocal, EnvProduction} {
		l, err := parseLimits(data, env)
		if err != nil {
			t.Fatal(err)
		}
		a := l.Admin
		if !slices.Equal(a.WaitSteps, want) || a.BlockAfter != 50 || a.BlockFor != 720*time.Hour || a.CloseAfterCodes != 50 {
			t.Errorf("%s: waits = %+v, block %d for %v, close %d", env, a.WaitSteps, a.BlockAfter, a.BlockFor, a.CloseAfterCodes)
		}
		if a.SessionIdle != 30*time.Minute || a.SessionMax != 8*time.Hour || a.MaxPasswordChecks != 2 || a.WaitEntriesPerDay != 200 ||
			a.VisitorRetention != 168*time.Hour || a.MaxVisitors != 10000 {
			t.Errorf("%s: %+v", env, a)
		}
		if l.Cleanup.InviteLabelRetention != 90*24*time.Hour {
			t.Errorf("%s: invite labels kept %v", env, l.Cleanup.InviteLabelRetention)
		}
		if l.Cleanup.DisabledRetention != 90*24*time.Hour || l.Cleanup.DeletedRetention != 90*24*time.Hour || l.Cleanup.UnblockedRetention != 90*24*time.Hour ||
			l.Cleanup.IdempotencyRetention != 24*time.Hour || l.Links.CreateTimeout != 4*time.Second {
			t.Errorf("%s: %+v, create timeout %v", env, l.Cleanup, l.Links.CreateTimeout)
		}
	}
}

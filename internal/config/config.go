// Package config loads settings from environment variables and the limits file.
package config

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strconv"
	"strings"
)

const (
	EnvLocal      = "local"
	EnvProduction = "production"
)

// MinCodegenKeyBytes matches codegen.MinKeyLength.
const MinCodegenKeyBytes = 32

// MinIPHashKeyBytes is the length of an HMAC-SHA256 output, the usual
// minimum for its key.
const MinIPHashKeyBytes = 32

// MinAdminKeyBytes is the shortest ADMIN_KEY: as long as the AES-256 key
// made from it.
const MinAdminKeyBytes = 32

// MaxProxyHops matches limits.MaxProxyHops.
const MaxProxyHops = 5

type Config struct {
	Env         string
	HTTPAddr    string
	DatabaseURL string
	// PublicBaseURL is the address people use to reach the service, with no
	// trailing slash. Short links are built from it.
	PublicBaseURL string
	PublicHost    string
	CodegenKey    []byte
	// IPHashKey keys the creator IP hash. It must stay the same across
	// restarts so the admin can match a creator's links.
	IPHashKey []byte
	// AdminKey protects the admin's 2FA secret and sessions.
	AdminKey []byte
	// TrustProxyHops is how many proxies in front of the server add to
	// X-Forwarded-For. 0 means the connection address is the visitor.
	TrustProxyHops int
	BlocklistFile  string
	// PreviewBotsFile lists User-Agent parts of link-preview fetchers.
	PreviewBotsFile string
	RedisURL        string
	// CacheEnabled is only turned off to measure the database load without
	// the cache, as in the k6 comparison.
	CacheEnabled bool
	Limits       Limits
}

func Load() (Config, error) {
	return load(os.Getenv)
}

// MigrateDatabaseURL returns the URL for the schema owner role. Only the
// migrate and admin commands use it; the server connects as the app role.
func MigrateDatabaseURL() (string, error) {
	return migrateURL(os.Getenv)
}

// LoadForCommands reads only what the invite commands need, so they work
// without the server's keys or Redis. They connect as the app role.
func LoadForCommands() (Config, error) {
	return loadForCommands(os.Getenv)
}

// LoadForAdmin reads what the admin commands need. DatabaseURL is the schema
// owner's, since the app role can't change the password or the 2FA secret.
func LoadForAdmin() (Config, error) {
	return loadForAdmin(os.Getenv)
}

func loadForAdmin(getenv func(string) string) (Config, error) {
	cfg := Config{Env: valueOr(getenv("SHORTLINK_ENV"), EnvLocal)}
	var urlErr, keyErr, err error
	cfg.DatabaseURL, urlErr = migrateURL(getenv)
	cfg.AdminKey, keyErr = adminKey(getenv)
	if err := errors.Join(urlErr, keyErr); err != nil {
		return Config{}, err
	}
	if cfg.Limits, err = readLimits(getenv, cfg.Env); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// adminKey has to differ from the other keys, so one leaked key doesn't
// weaken two controls.
func adminKey(getenv func(string) string) ([]byte, error) {
	key, err := parseKey("ADMIN_KEY", getenv("ADMIN_KEY"), MinAdminKeyBytes)
	if err != nil {
		return nil, err
	}
	for _, name := range []string{"CODEGEN_KEY", "IP_HASH_KEY"} {
		if other, err := hex.DecodeString(getenv(name)); err == nil && bytes.Equal(key, other) {
			return nil, fmt.Errorf("ADMIN_KEY must be different from %s", name)
		}
	}
	return key, nil
}

func loadForCommands(getenv func(string) string) (Config, error) {
	cfg := Config{
		Env:         valueOr(getenv("SHORTLINK_ENV"), EnvLocal),
		DatabaseURL: getenv("DATABASE_URL"),
	}
	if err := errors.Join(checkEnv(cfg.Env), checkDatabaseURL("DATABASE_URL", cfg.DatabaseURL, cfg.Env)); err != nil {
		return Config{}, err
	}
	var err error
	if cfg.Limits, err = readLimits(getenv, cfg.Env); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func load(getenv func(string) string) (Config, error) {
	cfg := Config{
		Env:             valueOr(getenv("SHORTLINK_ENV"), EnvLocal),
		HTTPAddr:        valueOr(getenv("HTTP_ADDR"), "127.0.0.1:8530"),
		DatabaseURL:     getenv("DATABASE_URL"),
		BlocklistFile:   valueOr(getenv("BLOCKLIST_FILE"), "config/blocked-domains.txt"),
		PreviewBotsFile: valueOr(getenv("PREVIEW_BOTS_FILE"), "config/preview-bots.txt"),
		RedisURL:        getenv("REDIS_URL"),
	}

	var errs []error
	if err := checkEnv(cfg.Env); err != nil {
		errs = append(errs, err)
	}
	if err := checkDatabaseURL("DATABASE_URL", cfg.DatabaseURL, cfg.Env); err != nil {
		errs = append(errs, err)
	}
	var err error
	if cfg.CodegenKey, err = parseKey("CODEGEN_KEY", getenv("CODEGEN_KEY"), MinCodegenKeyBytes); err != nil {
		errs = append(errs, err)
	}
	if cfg.IPHashKey, err = parseKey("IP_HASH_KEY", getenv("IP_HASH_KEY"), MinIPHashKeyBytes); err != nil {
		errs = append(errs, err)
	} else if cfg.CodegenKey != nil && bytes.Equal(cfg.IPHashKey, cfg.CodegenKey) {
		// One leaked key shouldn't weaken two controls.
		errs = append(errs, errors.New("IP_HASH_KEY must be different from CODEGEN_KEY"))
	}
	if cfg.AdminKey, err = adminKey(getenv); err != nil {
		errs = append(errs, err)
	}
	if cfg.TrustProxyHops, err = parseProxyHops(getenv("TRUST_PROXY_HOPS"), cfg.Env); err != nil {
		errs = append(errs, err)
	}
	if cfg.PublicBaseURL, cfg.PublicHost, err = parseBaseURL(getenv("PUBLIC_BASE_URL"), cfg.Env); err != nil {
		errs = append(errs, err)
	}
	if err := checkRedisURL(cfg.RedisURL, cfg.Env); err != nil {
		errs = append(errs, err)
	}
	if cfg.CacheEnabled, err = parseSwitch("CACHE_ENABLED", getenv("CACHE_ENABLED"), true); err != nil {
		errs = append(errs, err)
	}
	if len(errs) > 0 {
		return Config{}, errors.Join(errs...)
	}

	if cfg.Limits, err = readLimits(getenv, cfg.Env); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func readLimits(getenv func(string) string, env string) (Limits, error) {
	path := valueOr(getenv("LIMITS_FILE"), "config/limits.yaml")
	data, err := os.ReadFile(path) //nolint:gosec // path comes from the operator's own LIMITS_FILE setting
	if err != nil {
		return Limits{}, fmt.Errorf("reading limits file: %w", err)
	}
	l, err := parseLimits(data, env)
	if err != nil {
		return Limits{}, fmt.Errorf("limits file %s: %w", path, err)
	}
	return l, nil
}

func migrateURL(getenv func(string) string) (string, error) {
	env := valueOr(getenv("SHORTLINK_ENV"), EnvLocal)
	if err := checkEnv(env); err != nil {
		return "", err
	}
	raw := getenv("MIGRATE_DATABASE_URL")
	if err := checkDatabaseURL("MIGRATE_DATABASE_URL", raw, env); err != nil {
		return "", err
	}
	return raw, nil
}

func checkEnv(env string) error {
	if env != EnvLocal && env != EnvProduction {
		return fmt.Errorf("SHORTLINK_ENV must be %q or %q, got %q", EnvLocal, EnvProduction, env)
	}
	return nil
}

// checkDatabaseURL never puts the URL in its errors, because it contains a password.
func checkDatabaseURL(name, raw, env string) error {
	if raw == "" {
		return fmt.Errorf("%s is required", name)
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") || u.Host == "" {
		return fmt.Errorf("%s must be a postgres:// URL", name)
	}
	if env == EnvProduction {
		switch u.Query().Get("sslmode") {
		case "require", "verify-ca", "verify-full":
		default:
			return fmt.Errorf("%s must use sslmode=require or stricter in production", name)
		}
	}
	return nil
}

// checkRedisURL never puts the URL in its errors, because it contains a password.
func checkRedisURL(raw, env string) error {
	if raw == "" {
		return errors.New("REDIS_URL is required")
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "redis" && u.Scheme != "rediss") || u.Host == "" {
		return errors.New("REDIS_URL must be a redis:// or rediss:// URL")
	}
	if env == EnvProduction && u.Scheme != "rediss" {
		return errors.New("REDIS_URL must use rediss:// (TLS) in production")
	}
	return nil
}

func parseSwitch(name, raw string, fallback bool) (bool, error) {
	switch raw {
	case "":
		return fallback, nil
	case "true":
		return true, nil
	case "false":
		return false, nil
	}
	return false, fmt.Errorf("%s must be true or false", name)
}

// parseKey reads a hex secret. It never puts the key in its errors.
func parseKey(name, raw string, minBytes int) ([]byte, error) {
	if raw == "" {
		return nil, fmt.Errorf("%s is required", name)
	}
	key, err := hex.DecodeString(raw)
	if err != nil {
		return nil, fmt.Errorf("%s must be hex", name)
	}
	if len(key) < minBytes {
		return nil, fmt.Errorf("%s must be at least %d hex characters (%d bytes)", name, 2*minBytes, minBytes)
	}
	return key, nil
}

// parseProxyHops has no default in production: guessing too high lets
// visitors fake their address, and too low puts everyone in one bucket.
func parseProxyHops(raw, env string) (int, error) {
	if raw == "" {
		if env == EnvProduction {
			return 0, errors.New("TRUST_PROXY_HOPS is required in production")
		}
		return 0, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 || n > MaxProxyHops {
		return 0, fmt.Errorf("TRUST_PROXY_HOPS must be a whole number from 0 to %d", MaxProxyHops)
	}
	return n, nil
}

func parseBaseURL(raw, env string) (base, host string, err error) {
	if raw == "" {
		if env == EnvProduction {
			return "", "", errors.New("PUBLIC_BASE_URL is required in production")
		}
		raw = "http://localhost:8530"
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" ||
		u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.Trim(u.Path, "/") != "" {
		return "", "", errors.New("PUBLIC_BASE_URL must look like https://example.com, with no path")
	}
	if env == EnvProduction && u.Scheme != "https" {
		return "", "", errors.New("PUBLIC_BASE_URL must use https in production")
	}
	return u.Scheme + "://" + strings.ToLower(u.Host), strings.ToLower(u.Hostname()), nil
}

func valueOr(v, fallback string) string {
	if v == "" {
		return fallback
	}
	return v
}

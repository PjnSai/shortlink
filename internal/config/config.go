// Package config loads settings from environment variables and the limits file.
package config

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	"strings"
)

const (
	EnvLocal      = "local"
	EnvProduction = "production"
)

// MinCodegenKeyBytes matches codegen.MinKeyLength.
const MinCodegenKeyBytes = 32

type Config struct {
	Env         string
	HTTPAddr    string
	DatabaseURL string
	// PublicBaseURL is the address people use to reach the service, with no
	// trailing slash. Short links are built from it.
	PublicBaseURL string
	PublicHost    string
	CodegenKey    []byte
	BlocklistFile string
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
// migrate command uses it; the server connects as the app role.
func MigrateDatabaseURL() (string, error) {
	return migrateURL(os.Getenv)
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
	if cfg.CodegenKey, err = parseCodegenKey(getenv("CODEGEN_KEY")); err != nil {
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

	path := valueOr(getenv("LIMITS_FILE"), "config/limits.yaml")
	data, err := os.ReadFile(path) //nolint:gosec // path comes from the operator's own LIMITS_FILE setting
	if err != nil {
		return Config{}, fmt.Errorf("reading limits file: %w", err)
	}
	cfg.Limits, err = parseLimits(data, cfg.Env)
	if err != nil {
		return Config{}, fmt.Errorf("limits file %s: %w", path, err)
	}
	return cfg, nil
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

// parseCodegenKey never puts the key in its errors.
func parseCodegenKey(raw string) ([]byte, error) {
	if raw == "" {
		return nil, errors.New("CODEGEN_KEY is required")
	}
	key, err := hex.DecodeString(raw)
	if err != nil {
		return nil, errors.New("CODEGEN_KEY must be hex")
	}
	if len(key) < MinCodegenKeyBytes {
		return nil, fmt.Errorf("CODEGEN_KEY must be at least %d hex characters (%d bytes)", 2*MinCodegenKeyBytes, MinCodegenKeyBytes)
	}
	return key, nil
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

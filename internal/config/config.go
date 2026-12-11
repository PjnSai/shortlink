// Package config loads settings from environment variables and the limits file.
package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
)

const (
	EnvLocal      = "local"
	EnvProduction = "production"
)

type Config struct {
	Env         string
	HTTPAddr    string
	DatabaseURL string
	Limits      Limits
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
		Env:         valueOr(getenv("SHORTLINK_ENV"), EnvLocal),
		HTTPAddr:    valueOr(getenv("HTTP_ADDR"), "127.0.0.1:8530"),
		DatabaseURL: getenv("DATABASE_URL"),
	}

	var errs []error
	if err := checkEnv(cfg.Env); err != nil {
		errs = append(errs, err)
	}
	if err := checkDatabaseURL("DATABASE_URL", cfg.DatabaseURL, cfg.Env); err != nil {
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

func valueOr(v, fallback string) string {
	if v == "" {
		return fallback
	}
	return v
}

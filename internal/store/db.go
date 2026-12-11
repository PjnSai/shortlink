// Package store holds everything that talks to Postgres.
package store

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PjnSai/shortlink/internal/config"
)

// Open creates the connection pool. It doesn't connect straight away, so the
// server can start (and report not-ready) while the database is still down.
func Open(ctx context.Context, databaseURL string, limits config.DatabaseLimits) (*pgxpool.Pool, error) {
	cfg, err := pgxpool.ParseConfig(databaseURL)
	if err != nil {
		// The parse error can echo the URL, which holds the password.
		return nil, errors.New("DATABASE_URL could not be parsed")
	}
	cfg.MaxConns = limits.MaxConns
	cfg.MaxConnIdleTime = limits.MaxConnIdleTime

	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("creating database pool: %w", err)
	}
	return pool, nil
}

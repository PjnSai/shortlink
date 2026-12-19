package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	StatusActive   = "active"
	StatusDisabled = "disabled"
)

var (
	ErrNotFound  = errors.New("link not found")
	ErrCodeTaken = errors.New("code already in use")
)

type Link struct {
	ID         int64
	Code       string
	TargetURL  string
	TargetHost string
	Status     string
	CreatedAt  time.Time
	ExpiresAt  *time.Time
}

type NewLink struct {
	ID              int64
	Code            string
	TargetURL       string
	TargetHost      string
	ManageTokenHash []byte
	ExpiresAt       *time.Time
}

type Links struct {
	pool *pgxpool.Pool
	// OnLookup, if set, is called for every ByCode query. It feeds the
	// metric that shows how many redirects reached the database.
	OnLookup func()
}

func NewLinks(pool *pgxpool.Pool) *Links {
	return &Links{pool: pool}
}

// NextID takes the next number from the sequence. Sequences never hand out
// the same value twice, even to parallel requests, so no lock is needed.
func (s *Links) NextID(ctx context.Context) (int64, error) {
	var id int64
	if err := s.pool.QueryRow(ctx, "SELECT nextval('links_id_seq')").Scan(&id); err != nil {
		return 0, fmt.Errorf("next link id: %w", err)
	}
	return id, nil
}

func (s *Links) Insert(ctx context.Context, l NewLink) (Link, error) {
	const q = `
		INSERT INTO links (id, code, target_url, target_host, manage_token_hash, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6)
		RETURNING status, created_at`

	out := Link{
		ID:         l.ID,
		Code:       l.Code,
		TargetURL:  l.TargetURL,
		TargetHost: l.TargetHost,
		ExpiresAt:  l.ExpiresAt,
	}
	err := s.pool.QueryRow(ctx, q, l.ID, l.Code, l.TargetURL, l.TargetHost, l.ManageTokenHash, l.ExpiresAt).
		Scan(&out.Status, &out.CreatedAt)
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" && pgErr.ConstraintName == "links_code_key" {
			return Link{}, ErrCodeTaken
		}
		return Link{}, fmt.Errorf("insert link: %w", err)
	}
	return out, nil
}

func (s *Links) ByCode(ctx context.Context, code string) (Link, error) {
	const q = `
		SELECT id, code, target_url, target_host, status, created_at, expires_at
		FROM links WHERE code = $1`

	if s.OnLookup != nil {
		s.OnLookup()
	}
	var l Link
	err := s.pool.QueryRow(ctx, q, code).
		Scan(&l.ID, &l.Code, &l.TargetURL, &l.TargetHost, &l.Status, &l.CreatedAt, &l.ExpiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return Link{}, ErrNotFound
	}
	if err != nil {
		return Link{}, fmt.Errorf("find link: %w", err)
	}
	return l, nil
}

// SetStatus changes whether a link redirects. Anything that caches links has
// to clear its copy afterwards; cache.Cache.SetStatus does both.
func (s *Links) SetStatus(ctx context.Context, code, status string) error {
	tag, err := s.pool.Exec(ctx, "UPDATE links SET status = $2 WHERE code = $1", code, status)
	if err != nil {
		return fmt.Errorf("set link status: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// IsBlocked reports whether any of the given domains is in the admin's
// blocklist. Callers pass a host and its parent domains.
func (s *Links) IsBlocked(ctx context.Context, domains []string) (bool, error) {
	var blocked bool
	err := s.pool.QueryRow(ctx,
		"SELECT EXISTS (SELECT 1 FROM blocked_domains WHERE domain = ANY($1))", domains).
		Scan(&blocked)
	if err != nil {
		return false, fmt.Errorf("check blocked domains: %w", err)
	}
	return blocked, nil
}

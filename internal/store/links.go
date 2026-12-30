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
	// ErrDailyCap and ErrStorageFull mean nothing was written.
	ErrDailyCap    = errors.New("daily link cap reached")
	ErrStorageFull = errors.New("stored link cap reached")
	// So do these two: the admin has paused creating links, or blocked the
	// domain since it was last checked.
	ErrPaused  = errors.New("creating links is paused")
	ErrBlocked = errors.New("domain is blocked")
)

// Names in daily_counters.
const (
	CounterLinksCreated = "links_created"
	CounterNewReferrers = "new_referrers"
)

type Link struct {
	ID         int64
	Code       string
	TargetURL  string
	TargetHost string
	Status     string
	CreatedAt  time.Time
	ExpiresAt  *time.Time
	// Only ByToken fills these in.
	DisabledAt *time.Time
	HoldUntil  *time.Time
}

type NewLink struct {
	ID         int64
	Code       string
	TargetURL  string
	TargetHost string
	// Domains are the host and its parents, checked against the blocklist.
	Domains         []string
	ManageTokenHash []byte
	ExpiresAt       *time.Time
	// CreatorIPHash is the keyed hash from limits.CreatorHash, never an address.
	CreatorIPHash []byte
	// InviteHash is set when creating needs an invite code. One use of the
	// code is counted along with the insert.
	InviteHash []byte
	// KeyHash is the SHA-256 of the client's Idempotency-Key, if it sent one.
	// For KeyMaxAge the same key can't make a second link.
	KeyHash   []byte
	KeyMaxAge time.Duration
}

// Caps are checked in the same transaction as the insert.
type Caps struct {
	// Day is the UTC date the link counts towards.
	Day    time.Time
	Daily  int64
	Stored int64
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

// Insert stores a link if both caps allow it and the invite code, if one is
// needed, can be used. Adding to the daily counter locks its row until the
// transaction ends, so parallel creates take turns and can't overshoot
// either cap. If anything fails, the counter and the invite code's use count
// go back to where they were. ErrKeyUsed means the idempotency key has made a
// link already.
func (s *Links) Insert(ctx context.Context, l NewLink, c Caps) (Link, error) {
	if c.Daily < 1 || c.Stored < 1 {
		return Link{}, errors.New("insert link: caps must be set")
	}
	const bump = `
		INSERT INTO daily_counters (day, name, value) VALUES ($1, '` + CounterLinksCreated + `', 1)
		ON CONFLICT (day, name) DO UPDATE SET value = daily_counters.value + 1
		RETURNING value`
	const insert = `
		INSERT INTO links (id, code, target_url, target_host, manage_token_hash, expires_at, creator_ip_hash, invite_id, idempotency_key_hash)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		RETURNING status, created_at`

	out := Link{
		ID:         l.ID,
		Code:       l.Code,
		TargetURL:  l.TargetURL,
		TargetHost: l.TargetHost,
		ExpiresAt:  l.ExpiresAt,
	}
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if l.KeyHash != nil {
			if err := claimKey(ctx, tx, l.KeyHash, l.KeyMaxAge); err != nil {
				return err
			}
		}
		if err := mayCreate(ctx, tx, l.Domains); err != nil {
			return err
		}
		// After mayCreate's lock: a bulk disable holds that one first and then
		// locks links, so the other way round could deadlock.
		if l.KeyHash != nil {
			if err := freeOldKey(ctx, tx, l.KeyHash); err != nil {
				return err
			}
		}
		// Before the counter, so a wrong code never holds up other creates.
		var inviteID *int64
		if l.InviteHash != nil {
			id, err := useInvite(ctx, tx, l.InviteHash)
			if err != nil {
				return err
			}
			inviteID = &id
		}
		var today int64
		if err := tx.QueryRow(ctx, bump, c.Day).Scan(&today); err != nil {
			return err
		}
		if today > c.Daily {
			return ErrDailyCap
		}
		var stored int64
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM links").Scan(&stored); err != nil {
			return err
		}
		if stored >= c.Stored {
			return ErrStorageFull
		}
		return tx.QueryRow(ctx, insert, l.ID, l.Code, l.TargetURL, l.TargetHost, l.ManageTokenHash, l.ExpiresAt, l.CreatorIPHash, inviteID, l.KeyHash).
			Scan(&out.Status, &out.CreatedAt)
	})
	if err != nil {
		if errors.Is(err, ErrDailyCap) || errors.Is(err, ErrStorageFull) || errors.Is(err, ErrInviteInvalid) ||
			errors.Is(err, ErrPaused) || errors.Is(err, ErrBlocked) || errors.Is(err, ErrKeyUsed) {
			return Link{}, err
		}
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			switch pgErr.ConstraintName {
			case "links_code_key":
				return Link{}, ErrCodeTaken
			case "links_idempotency_key_hash_key":
				return Link{}, ErrKeyUsed
			}
		}
		return Link{}, fmt.Errorf("insert link: %w", err)
	}
	return out, nil
}

// mayCreate reads the pause switch and the blocklist. Creates share the lock,
// so they don't hold each other up, but a pause or a domain block waits for
// the ones already running and stops the rest here.
func mayCreate(ctx context.Context, tx pgx.Tx, domains []string) error {
	const q = `
		SELECT ` + creationPaused + `,
			EXISTS (SELECT 1 FROM blocked_domains WHERE domain = ANY($1))`
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock_shared($1)", createLock); err != nil {
		return err
	}
	var paused, blocked bool
	if err := tx.QueryRow(ctx, q, domains).Scan(&paused, &blocked); err != nil {
		return err
	}
	switch {
	case paused:
		return ErrPaused
	case blocked:
		return ErrBlocked
	}
	return nil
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

package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	// ErrInviteInvalid covers every reason a code can't be used. Callers
	// aren't told which one, so nobody can test codes for being real.
	ErrInviteInvalid  = errors.New("invite code can't be used")
	ErrInviteNotFound = errors.New("no invite with that id")
)

// Invite states, for listing.
const (
	InviteActive  = "active"
	InviteRevoked = "revoked"
	InviteExpired = "expired"
	InviteUsedUp  = "used up"
)

type Invite struct {
	ID        int64
	Label     string
	MaxUses   int
	Uses      int
	ExpiresAt time.Time
	State     string
}

type NewInvite struct {
	CodeHash  []byte
	Label     string
	MaxUses   int
	ExpiresIn time.Duration
}

type Invites struct {
	pool *pgxpool.Pool
}

func NewInvites(pool *pgxpool.Pool) *Invites {
	return &Invites{pool: pool}
}

// Create stores a new code. The expiry is worked out by the database, whose
// clock is also the one that decides when it has passed.
func (s *Invites) Create(ctx context.Context, n NewInvite) (Invite, error) {
	const q = `
		INSERT INTO invite_codes (code_hash, label, max_uses, expires_at)
		VALUES ($1, $2, $3, now() + make_interval(secs => $4::double precision))
		RETURNING id, expires_at`
	out := Invite{Label: n.Label, MaxUses: n.MaxUses, State: InviteActive}
	err := s.pool.QueryRow(ctx, q, n.CodeHash, n.Label, n.MaxUses, n.ExpiresIn.Seconds()).Scan(&out.ID, &out.ExpiresAt)
	if err != nil {
		return Invite{}, fmt.Errorf("create invite: %w", err)
	}
	return out, nil
}

func (s *Invites) List(ctx context.Context) ([]Invite, error) {
	const q = `
		SELECT id, label, max_uses, uses, expires_at,
		       CASE WHEN revoked_at IS NOT NULL THEN '` + InviteRevoked + `'
		            WHEN expires_at <= now() THEN '` + InviteExpired + `'
		            WHEN uses >= max_uses THEN '` + InviteUsedUp + `'
		            ELSE '` + InviteActive + `' END
		FROM invite_codes ORDER BY id`
	rows, err := s.pool.Query(ctx, q)
	if err != nil {
		return nil, fmt.Errorf("list invites: %w", err)
	}
	defer rows.Close()

	var out []Invite
	for rows.Next() {
		var i Invite
		if err := rows.Scan(&i.ID, &i.Label, &i.MaxUses, &i.Uses, &i.ExpiresAt, &i.State); err != nil {
			return nil, fmt.Errorf("list invites: %w", err)
		}
		out = append(out, i)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("list invites: %w", err)
	}
	return out, nil
}

// Revoke stops a code being used again. Links already made with it carry on
// working. Revoking twice keeps the first date.
func (s *Invites) Revoke(ctx context.Context, id int64) error {
	tag, err := s.pool.Exec(ctx, "UPDATE invite_codes SET revoked_at = COALESCE(revoked_at, now()) WHERE id = $1", id)
	if err != nil {
		return fmt.Errorf("revoke invite: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrInviteNotFound
	}
	return nil
}

// useInvite counts one use and returns the code's id. The conditions are in
// the UPDATE itself: parallel requests queue on the row and each checks the
// count the one before it left, so a code can't go over its maximum.
func useInvite(ctx context.Context, tx pgx.Tx, codeHash []byte) (int64, error) {
	const q = `
		UPDATE invite_codes SET uses = uses + 1
		WHERE code_hash = $1 AND revoked_at IS NULL AND expires_at > now() AND uses < max_uses
		RETURNING id`
	var id int64
	err := tx.QueryRow(ctx, q, codeHash).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, ErrInviteInvalid
	}
	return id, err
}

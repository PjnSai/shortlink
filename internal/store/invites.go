package store

import (
	"context"
	"errors"
	"fmt"
	"strconv"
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
	ID        int64     `json:"id"`
	Label     string    `json:"label"`
	MaxUses   int       `json:"max_uses"`
	Uses      int       `json:"uses"`
	ExpiresAt time.Time `json:"expires_at"`
	State     string    `json:"state"`
}

type NewInvite struct {
	CodeHash  []byte
	Label     string
	MaxUses   int
	ExpiresIn time.Duration
}

// Invites is used by the invite commands and the admin pages. Every change is
// recorded in the audit log, and so is reading the list from a command.
type Invites struct {
	pool  *pgxpool.Pool
	actor string
}

// NewInvites is for the commands.
func NewInvites(pool *pgxpool.Pool) *Invites {
	return &Invites{pool: pool, actor: actorCLI}
}

// NewAdminInvites is for the admin pages.
func NewAdminInvites(pool *pgxpool.Pool) *Invites {
	return &Invites{pool: pool, actor: actorAdmin}
}

// Create stores a new code. The expiry is worked out by the database, whose
// clock is also the one that decides when it has passed.
func (s *Invites) Create(ctx context.Context, n NewInvite) (Invite, error) {
	const q = `
		INSERT INTO invite_codes (code_hash, label, max_uses, expires_at)
		VALUES ($1, $2, $3, now() + make_interval(secs => $4::double precision))
		RETURNING id, expires_at`
	out := Invite{Label: n.Label, MaxUses: n.MaxUses, State: InviteActive}
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, q, n.CodeHash, n.Label, n.MaxUses, n.ExpiresIn.Seconds()).Scan(&out.ID, &out.ExpiresAt); err != nil {
			return err
		}
		return s.audit(ctx, tx, "invite_create", out.ID)
	})
	if err != nil {
		return Invite{}, fmt.Errorf("create invite: %w", err)
	}
	return out, nil
}

func (s *Invites) audit(ctx context.Context, tx pgx.Tx, action string, id int64) error {
	return addAudit(ctx, tx, kindImportant, s.actor, action, strconv.FormatInt(id, 10), nil)
}

func (s *Invites) List(ctx context.Context) ([]Invite, error) {
	const q = `
		SELECT id, label, max_uses, uses, expires_at,
		       CASE WHEN revoked_at IS NOT NULL THEN '` + InviteRevoked + `'
		            WHEN expires_at <= now() THEN '` + InviteExpired + `'
		            WHEN uses >= max_uses THEN '` + InviteUsedUp + `'
		            ELSE '` + InviteActive + `' END
		FROM invite_codes ORDER BY id`
	var out []Invite
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if s.actor == actorCLI {
			if err := addAudit(ctx, tx, kindImportant, actorCLI, "invite_list", "", nil); err != nil {
				return err
			}
		}
		rows, err := tx.Query(ctx, q)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var i Invite
			if err := rows.Scan(&i.ID, &i.Label, &i.MaxUses, &i.Uses, &i.ExpiresAt, &i.State); err != nil {
				return err
			}
			out = append(out, i)
		}
		return rows.Err()
	})
	if err != nil {
		return nil, fmt.Errorf("list invites: %w", err)
	}
	return out, nil
}

const revokeInvite = "UPDATE invite_codes SET revoked_at = COALESCE(revoked_at, now()) WHERE id = $1"

// Revoke stops a code being used again. Links already made with it carry on
// working. Revoking twice keeps the first date.
func (s *Invites) Revoke(ctx context.Context, id int64) error {
	return s.change(ctx, "invite_revoke", revokeInvite, id)
}

// ClearLabel blanks a label at once, for when it names someone who has asked
// to be erased.
func (s *Invites) ClearLabel(ctx context.Context, id int64) error {
	return s.change(ctx, "invite_clear_label", "UPDATE invite_codes SET label = '' WHERE id = $1", id)
}

func (s *Invites) change(ctx context.Context, action, query string, id int64) error {
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, query, id)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrInviteNotFound
		}
		return s.audit(ctx, tx, action, id)
	})
	if err != nil && !errors.Is(err, ErrInviteNotFound) {
		return fmt.Errorf("%s: %w", action, err)
	}
	return err
}

// ClearOldLabels blanks the labels of codes that expired or were revoked
// before the cutoff.
func (s *Invites) ClearOldLabels(ctx context.Context, before time.Time) (int64, error) {
	// LEAST ignores a NULL revoked_at.
	tag, err := s.pool.Exec(ctx,
		"UPDATE invite_codes SET label = '' WHERE label <> '' AND LEAST(expires_at, revoked_at) < $1", before)
	if err != nil {
		return 0, fmt.Errorf("clear old invite labels: %w", err)
	}
	return tag.RowsAffected(), nil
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

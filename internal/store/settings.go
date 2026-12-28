package store

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	settingInviteMode     = "invite_mode"
	settingCodegenKey     = "codegen_key"
	settingCreationPaused = "creation_paused"
)

// creationPaused is SQL that's true if creating links is paused. No row means
// it never has been; anything stored but false counts as paused.
const creationPaused = "EXISTS (SELECT 1 FROM settings WHERE key = '" + settingCreationPaused + "' AND value <> 'false'::jsonb)"

type Settings struct {
	pool  *pgxpool.Pool
	actor string
}

// NewSettings is for the commands and the server itself.
func NewSettings(pool *pgxpool.Pool) *Settings {
	return &Settings{pool: pool, actor: actorCLI}
}

// NewAdminSettings is for the admin pages.
func NewAdminSettings(pool *pgxpool.Pool) *Settings {
	return &Settings{pool: pool, actor: actorAdmin}
}

func (s *Settings) CreationPaused(ctx context.Context) (bool, error) {
	var paused bool
	if err := s.pool.QueryRow(ctx, "SELECT "+creationPaused).Scan(&paused); err != nil {
		return false, fmt.Errorf("read creation pause: %w", err)
	}
	return paused, nil
}

// InviteMode returns nil if the setting has never been made.
func (s *Settings) InviteMode(ctx context.Context) (*bool, error) {
	// Anything but true or false comes back as NULL.
	const q = `
		SELECT CASE WHEN jsonb_typeof(value) = 'boolean' THEN value::boolean END
		FROM settings WHERE key = $1`
	var on *bool
	err := s.pool.QueryRow(ctx, q, settingInviteMode).Scan(&on)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read invite mode: %w", err)
	}
	if on == nil {
		return nil, errors.New("read invite mode: stored value isn't true or false")
	}
	return on, nil
}

// SetInviteMode is used by the invite-mode command.
func (s *Settings) SetInviteMode(ctx context.Context, on bool) error {
	return s.Change(ctx, SwitchChange{InviteMode: &on})
}

// SwitchChange has the switches to change. Nil ones stay as they are.
type SwitchChange struct {
	CreationPaused *bool
	InviteMode     *bool
}

// Change saves all of the changes or none. Once a pause is saved, no more
// links can be created: it waits for creates that are already running.
func (s *Settings) Change(ctx context.Context, c SwitchChange) error {
	const q = `
		INSERT INTO settings (key, value) VALUES ($1, to_jsonb($2::boolean))
		ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()`
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		set := func(key string, on *bool) error {
			if on == nil {
				return nil
			}
			if _, err := tx.Exec(ctx, q, key, *on); err != nil {
				return err
			}
			return addAudit(ctx, tx, kindImportant, s.actor, key, "", auditDetails{"on": *on})
		}
		if c.CreationPaused != nil {
			if err := lockCreates(ctx, tx); err != nil {
				return err
			}
		}
		if err := set(settingCreationPaused, c.CreationPaused); err != nil {
			return err
		}
		return set(settingInviteMode, c.InviteMode)
	})
	if err != nil {
		return fmt.Errorf("change settings: %w", err)
	}
	return nil
}

// CodegenKey returns the fingerprint of the key stored codes were made with,
// and whether some older links were made with another key. ok is false if
// none has been saved.
func (s *Settings) CodegenKey(ctx context.Context) (fingerprint string, mixed, ok bool, err error) {
	const q = `
		SELECT COALESCE(value->>'fingerprint', ''), COALESCE(value->'mixed' = 'true', true)
		FROM settings WHERE key = $1`
	err = s.pool.QueryRow(ctx, q, settingCodegenKey).Scan(&fingerprint, &mixed)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", false, false, nil
	}
	if err != nil {
		return "", false, false, fmt.Errorf("read key fingerprint: %w", err)
	}
	return fingerprint, mixed, true, nil
}

// SaveCodegenKey never replaces a fingerprint that's already there, so two
// servers starting together with different keys can't both think they're right.
func (s *Settings) SaveCodegenKey(ctx context.Context, fingerprint string, mixed bool) error {
	const q = `
		INSERT INTO settings (key, value)
		VALUES ($1, jsonb_build_object('fingerprint', $2::text, 'mixed', $3::boolean))
		ON CONFLICT (key) DO NOTHING`
	if _, err := s.pool.Exec(ctx, q, settingCodegenKey, fingerprint, mixed); err != nil {
		return fmt.Errorf("save key fingerprint: %w", err)
	}
	return nil
}

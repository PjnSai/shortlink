package store

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// ErrKeyUsed means another request with the same idempotency key got there
// first. Nothing was written; ByIdempotencyKey says what it made.
var ErrKeyUsed = errors.New("idempotency key already used")

// FirstLink is what an idempotency key was first used for.
type FirstLink struct {
	Link
	ManageTokenHash []byte
	// Deleted is set if the link has gone since. Only TargetURL is filled in
	// then, and not even that once its 90-day record has been erased.
	Deleted bool
}

// ByIdempotencyKey finds the link made with a key within the last maxAge.
// Older keys count as never used, whether or not cleanup has cleared them.
func (s *Links) ByIdempotencyKey(ctx context.Context, keyHash []byte, maxAge time.Duration) (FirstLink, error) {
	first, err := findKey(ctx, s.pool, keyHash, maxAge)
	if err != nil && !errors.Is(err, ErrNotFound) {
		return FirstLink{}, fmt.Errorf("find idempotency key: %w", err)
	}
	return first, err
}

// findKey looks in both places with one query, so a link being deleted at that
// moment can't be missed in both.
func findKey(ctx context.Context, db querier, keyHash []byte, maxAge time.Duration) (FirstLink, error) {
	const q = `
		SELECT id, code, target_url, target_host, status, created_at, expires_at, manage_token_hash, false
		FROM links
		WHERE idempotency_key_hash = $1 AND created_at > now() - make_interval(secs => $2::double precision)
		UNION ALL
		SELECT 0, '', COALESCE(d.target_url, ''), '', '', u.made_at, NULL, NULL, true
		FROM used_idempotency_keys u LEFT JOIN deleted_links d ON d.id = u.deleted_link_id
		WHERE u.key_hash = $1 AND u.made_at > now() - make_interval(secs => $2::double precision)`
	var f FirstLink
	err := db.QueryRow(ctx, q, keyHash, maxAge.Seconds()).
		Scan(&f.ID, &f.Code, &f.TargetURL, &f.TargetHost, &f.Status, &f.CreatedAt, &f.ExpiresAt, &f.ManageTokenHash, &f.Deleted)
	if errors.Is(err, pgx.ErrNoRows) {
		return FirstLink{}, ErrNotFound
	}
	return f, err
}

// keyLock is the first half of a lock on one idempotency key. The number only
// has to be unique here.
const keyLock = 7302

// claimKey makes requests with the same key take turns, and returns ErrKeyUsed
// to the ones that come after a link was made. It has to be the first thing in
// the transaction: the pause, the invite and the caps are for new links only.
func claimKey(ctx context.Context, tx pgx.Tx, keyHash []byte, maxAge time.Duration) error {
	// Two keys that share these four bytes only wait for each other.
	part := int32(binary.BigEndian.Uint32(keyHash)) //nolint:gosec // any value will do, negative ones too
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1, $2)", keyLock, part); err != nil {
		return err
	}
	_, err := findKey(ctx, tx, keyHash, maxAge)
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	return ErrKeyUsed
}

// freeOldKey forgets an earlier use of a key that's past its time but hasn't
// been cleaned up yet.
func freeOldKey(ctx context.Context, tx pgx.Tx, keyHash []byte) error {
	if _, err := tx.Exec(ctx, "UPDATE links SET idempotency_key_hash = NULL WHERE idempotency_key_hash = $1", keyHash); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, "DELETE FROM used_idempotency_keys WHERE key_hash = $1", keyHash)
	return err
}

// ClearOldIdempotencyKeys forgets the keys of links made before the cutoff.
func (s *Links) ClearOldIdempotencyKeys(ctx context.Context, before time.Time) (int64, error) {
	cleared, err := s.pool.Exec(ctx,
		"UPDATE links SET idempotency_key_hash = NULL WHERE idempotency_key_hash IS NOT NULL AND created_at < $1", before)
	if err != nil {
		return 0, fmt.Errorf("clear old idempotency keys: %w", err)
	}
	deleted, err := s.pool.Exec(ctx, "DELETE FROM used_idempotency_keys WHERE made_at < $1", before)
	if err != nil {
		return cleared.RowsAffected(), fmt.Errorf("delete old idempotency keys: %w", err)
	}
	return cleared.RowsAffected() + deleted.RowsAffected(), nil
}

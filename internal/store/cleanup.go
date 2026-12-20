package store

import (
	"context"
	"fmt"
	"time"
)

// DeleteExpired deletes links that expired before the cutoff, batch rows at
// a time so no single statement holds locks for long. Their stats go with
// them (ON DELETE CASCADE).
func (s *Links) DeleteExpired(ctx context.Context, before time.Time, batch int) (int64, error) {
	const q = `
		DELETE FROM links WHERE id IN (
			SELECT id FROM links WHERE expires_at < $1 LIMIT $2
		)`
	if batch < 1 {
		return 0, fmt.Errorf("delete expired links: batch size %d", batch)
	}
	var total int64
	for {
		tag, err := s.pool.Exec(ctx, q, before, batch)
		if err != nil {
			return total, fmt.Errorf("delete expired links: %w", err)
		}
		total += tag.RowsAffected()
		if tag.RowsAffected() < int64(batch) {
			return total, nil
		}
	}
}

// ClearCreatorHashes removes the creator IP hash from links created before
// the cutoff. After that the link can no longer be matched to its creator.
func (s *Links) ClearCreatorHashes(ctx context.Context, before time.Time) (int64, error) {
	tag, err := s.pool.Exec(ctx,
		"UPDATE links SET creator_ip_hash = NULL WHERE creator_ip_hash IS NOT NULL AND created_at < $1", before)
	if err != nil {
		return 0, fmt.Errorf("clear creator hashes: %w", err)
	}
	return tag.RowsAffected(), nil
}

// DeleteOldCounters removes daily counters for days before the cutoff.
func (s *Links) DeleteOldCounters(ctx context.Context, before time.Time) (int64, error) {
	tag, err := s.pool.Exec(ctx, "DELETE FROM daily_counters WHERE day < $1", before)
	if err != nil {
		return 0, fmt.Errorf("delete old counters: %w", err)
	}
	return tag.RowsAffected(), nil
}

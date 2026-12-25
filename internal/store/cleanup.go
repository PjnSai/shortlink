package store

import (
	"context"
	"fmt"
	"time"
)

// DeleteExpired deletes links that expired before the cutoff, batch rows at
// a time so no single statement holds locks for long. Their stats go with
// them (ON DELETE CASCADE). Disabled links are left to DeleteOldDisabled.
func (s *Links) DeleteExpired(ctx context.Context, before time.Time, batch int) (int64, error) {
	const q = `
		DELETE FROM links WHERE id IN (
			SELECT id FROM links WHERE expires_at < $1 AND status <> '` + StatusDisabled + `' LIMIT $2
		)`
	return s.deleteInBatches(ctx, "delete expired links", q, batch, before)
}

// DeleteOldDisabled erases links disabled before the cutoff, unless a hold
// lasts past now.
func (s *Links) DeleteOldDisabled(ctx context.Context, before, now time.Time, batch int) (int64, error) {
	const q = `
		DELETE FROM links WHERE id IN (
			SELECT id FROM links WHERE disabled_at < $1 AND (hold_until IS NULL OR hold_until < $2) LIMIT $3
		)`
	return s.deleteInBatches(ctx, "delete old disabled links", q, batch, before, now)
}

// EraseOldDeleted erases the records of links deleted before the cutoff.
func (s *Links) EraseOldDeleted(ctx context.Context, before time.Time, batch int) (int64, error) {
	const q = `
		DELETE FROM deleted_links WHERE id IN (
			SELECT id FROM deleted_links WHERE deleted_at < $1 LIMIT $2
		)`
	return s.deleteInBatches(ctx, "erase old deleted-link records", q, batch, before)
}

// EraseOldUnblocked erases the records of domains unblocked before the cutoff.
func (s *Links) EraseOldUnblocked(ctx context.Context, before time.Time, batch int) (int64, error) {
	const q = `
		DELETE FROM unblocked_domains WHERE id IN (
			SELECT id FROM unblocked_domains WHERE unblocked_at < $1 LIMIT $2
		)`
	return s.deleteInBatches(ctx, "erase old unblocked-domain records", q, batch, before)
}

// deleteInBatches repeats a delete until it finds less than a full batch. The
// batch size is the query's last parameter.
func (s *Links) deleteInBatches(ctx context.Context, doing, query string, batch int, args ...any) (int64, error) {
	if batch < 1 {
		return 0, fmt.Errorf("%s: batch size %d", doing, batch)
	}
	args = append(args, batch)
	var total int64
	for {
		tag, err := s.pool.Exec(ctx, query, args...)
		if err != nil {
			return total, fmt.Errorf("%s: %w", doing, err)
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

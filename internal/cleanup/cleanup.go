// Package cleanup deletes data once it's past its retention period.
package cleanup

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/PjnSai/shortlink/internal/config"
)

// What a run removed, for Counters.Cleaned.
const (
	KindExpiredLinks  = "expired_links"
	KindCreatorHashes = "creator_hashes"
	KindCounters      = "daily_counters"
	KindInviteLabels  = "invite_labels"
	KindSessions      = "admin_sessions"
	KindLoginWaits    = "login_waits"
	KindAudit         = "audit_log"
	KindDisabled      = "disabled_links"
	KindDeleted       = "deleted_links"
	KindUnblocked     = "unblocked_domains"
	KindIdempotency   = "idempotency_keys"
)

// Store is what the job needs from store.Links, store.Invites and store.Admin.
// The admin's own limits say how long sessions and waits last.
type Store interface {
	DeleteExpired(ctx context.Context, before time.Time, batch int) (int64, error)
	ClearCreatorHashes(ctx context.Context, before time.Time) (int64, error)
	DeleteOldCounters(ctx context.Context, before time.Time) (int64, error)
	ClearOldLabels(ctx context.Context, before time.Time) (int64, error)
	DeleteOldSessions(ctx context.Context, now time.Time) (int64, error)
	DeleteOldWaits(ctx context.Context, now time.Time) (int64, error)
	EraseOldAudit(ctx context.Context, batch int) (int64, error)
	DeleteOldDisabled(ctx context.Context, before, now time.Time, batch int) (int64, error)
	EraseOldDeleted(ctx context.Context, before time.Time, batch int) (int64, error)
	EraseOldUnblocked(ctx context.Context, before time.Time, batch int) (int64, error)
	ClearOldIdempotencyKeys(ctx context.Context, before time.Time) (int64, error)
}

// Counters feeds /metrics. metrics.Metrics implements it.
type Counters interface {
	Cleaned(kind string, n int64)
	CleanupFailed()
}

type Job struct {
	store    Store
	limits   config.CleanupLimits
	logger   *slog.Logger
	counters Counters
	now      func() time.Time
}

func New(s Store, limits config.CleanupLimits, logger *slog.Logger, counters Counters) *Job {
	return &Job{store: s, limits: limits, logger: logger, counters: counters, now: time.Now}
}

// Run cleans up straight away, because a free host that sleeps when idle may
// never stay up for a full interval, and then once every interval until ctx
// is cancelled.
func (j *Job) Run(ctx context.Context) {
	tick := time.NewTicker(j.limits.Interval)
	defer tick.Stop()
	for {
		_ = j.RunOnce(ctx)
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// RunOnce does every step even if an earlier one fails, so one problem
// doesn't stop the rest of the clean-up. If ctx is cancelled (the server
// is stopping) it returns quietly: that isn't a failure.
func (j *Job) RunOnce(ctx context.Context) error {
	parent := ctx
	ctx, cancel := context.WithTimeout(ctx, j.limits.Timeout)
	defer cancel()

	now := j.now().UTC()
	y, m, d := now.Date()
	today := time.Date(y, m, d, 0, 0, 0, 0, time.UTC)

	var errs []error
	step := func(kind string, n int64, err error) {
		if err != nil && parent.Err() != nil {
			return
		}
		if err != nil {
			errs = append(errs, err)
			if j.counters != nil {
				j.counters.CleanupFailed()
			}
			j.logger.Warn("cleanup step failed", "kind", kind, "err", err)
		}
		if n > 0 {
			if j.counters != nil {
				j.counters.Cleaned(kind, n)
			}
			j.logger.Info("cleaned up", "kind", kind, "rows", n)
		}
	}

	n, err := j.store.DeleteExpired(ctx, now.Add(-j.limits.ExpiredGrace), j.limits.BatchSize)
	step(KindExpiredLinks, n, err)
	n, err = j.store.ClearCreatorHashes(ctx, now.Add(-j.limits.CreatorHashRetention))
	step(KindCreatorHashes, n, err)
	n, err = j.store.DeleteOldCounters(ctx, today.Add(-j.limits.CounterRetention))
	step(KindCounters, n, err)
	n, err = j.store.ClearOldLabels(ctx, now.Add(-j.limits.InviteLabelRetention))
	step(KindInviteLabels, n, err)
	n, err = j.store.DeleteOldSessions(ctx, now)
	step(KindSessions, n, err)
	n, err = j.store.DeleteOldWaits(ctx, now)
	step(KindLoginWaits, n, err)
	n, err = j.store.EraseOldAudit(ctx, j.limits.BatchSize)
	step(KindAudit, n, err)
	n, err = j.store.DeleteOldDisabled(ctx, now.Add(-j.limits.DisabledRetention), now, j.limits.BatchSize)
	step(KindDisabled, n, err)
	n, err = j.store.EraseOldDeleted(ctx, now.Add(-j.limits.DeletedRetention), j.limits.BatchSize)
	step(KindDeleted, n, err)
	n, err = j.store.EraseOldUnblocked(ctx, now.Add(-j.limits.UnblockedRetention), j.limits.BatchSize)
	step(KindUnblocked, n, err)
	n, err = j.store.ClearOldIdempotencyKeys(ctx, now.Add(-j.limits.IdempotencyRetention))
	step(KindIdempotency, n, err)
	if parent.Err() != nil {
		return nil
	}
	return errors.Join(errs...)
}

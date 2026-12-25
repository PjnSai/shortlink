package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// ErrDisabled means the admin has disabled the link, so its creator can't
// delete it and remove the evidence.
var ErrDisabled = errors.New("link is disabled")

// ByToken finds a link by its code and manage token hash together, so a
// token for one link is no use on another. A wrong token and an unknown
// code both give ErrNotFound.
func (s *Links) ByToken(ctx context.Context, code string, tokenHash []byte) (Link, error) {
	const q = `
		SELECT id, code, target_url, target_host, status, created_at, expires_at, disabled_at, hold_until
		FROM links WHERE code = $1 AND manage_token_hash = $2`
	var l Link
	err := s.pool.QueryRow(ctx, q, code, tokenHash).
		Scan(&l.ID, &l.Code, &l.TargetURL, &l.TargetHost, &l.Status, &l.CreatedAt, &l.ExpiresAt, &l.DisabledAt, &l.HoldUntil)
	if errors.Is(err, pgx.ErrNoRows) {
		return Link{}, ErrNotFound
	}
	if err != nil {
		return Link{}, fmt.Errorf("find link by token: %w", err)
	}
	return l, nil
}

// Stats holds totals since the link was made, and the days and referrers
// from the period asked for. Days with no clicks aren't listed.
type Stats struct {
	Clicks    int64
	Previews  int64
	Days      []DayTotal
	Referrers []RefTotal
}

type DayTotal struct {
	Day      time.Time
	Clicks   int64
	Previews int64
}

type RefTotal struct {
	Host   string
	Clicks int64
}

func (s *Links) Stats(ctx context.Context, linkID int64, from time.Time, topReferrers int) (Stats, error) {
	const totals = `
		SELECT COALESCE(sum(clicks), 0)::bigint, COALESCE(sum(previews), 0)::bigint
		FROM click_daily WHERE link_id = $1`
	const days = `
		SELECT day, clicks, previews FROM click_daily
		WHERE link_id = $1 AND day >= $2 ORDER BY day`
	const referrers = `
		SELECT host, sum(clicks)::bigint AS total FROM referrer_daily
		WHERE link_id = $1 AND day >= $2
		GROUP BY host ORDER BY total DESC, host LIMIT $3`

	var out Stats
	if err := s.pool.QueryRow(ctx, totals, linkID).Scan(&out.Clicks, &out.Previews); err != nil {
		return Stats{}, fmt.Errorf("click totals: %w", err)
	}

	rows, err := s.pool.Query(ctx, days, linkID, from)
	if err != nil {
		return Stats{}, fmt.Errorf("clicks by day: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var d DayTotal
		if err := rows.Scan(&d.Day, &d.Clicks, &d.Previews); err != nil {
			return Stats{}, fmt.Errorf("clicks by day: %w", err)
		}
		out.Days = append(out.Days, d)
	}
	if err := rows.Err(); err != nil {
		return Stats{}, fmt.Errorf("clicks by day: %w", err)
	}

	refs, err := s.pool.Query(ctx, referrers, linkID, from, topReferrers)
	if err != nil {
		return Stats{}, fmt.Errorf("top referrers: %w", err)
	}
	defer refs.Close()
	for refs.Next() {
		var r RefTotal
		if err := refs.Scan(&r.Host, &r.Clicks); err != nil {
			return Stats{}, fmt.Errorf("top referrers: %w", err)
		}
		out.Referrers = append(out.Referrers, r)
	}
	if err := refs.Err(); err != nil {
		return Stats{}, fmt.Errorf("top referrers: %w", err)
	}
	return out, nil
}

// RotateToken swaps the stored hash in one statement, so there's no moment
// when both tokens work. ErrNotFound means the old token was wrong.
func (s *Links) RotateToken(ctx context.Context, code string, oldHash, newHash []byte) error {
	tag, err := s.pool.Exec(ctx,
		"UPDATE links SET manage_token_hash = $3 WHERE code = $1 AND manage_token_hash = $2", code, oldHash, newHash)
	if err != nil {
		return fmt.Errorf("rotate manage token: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// Delete removes a link and its stats for whoever holds its token, and keeps
// a record of it for 90 days that only the admin can see. The status is checked in the same statement, so a link disabled a moment
// earlier is kept. Anything that caches links has to clear its copy too;
// cache.Cache.Delete does both.
func (s *Links) Delete(ctx context.Context, code string, tokenHash []byte) error {
	const q = `
		WITH gone AS (
			DELETE FROM links WHERE code = $1 AND manage_token_hash = $2 AND status <> '` + StatusDisabled + `'
			RETURNING code, target_url, created_at
		)
		INSERT INTO deleted_links (code, target_url, created_at, deleted_by)
		SELECT code, target_url, created_at, '` + deletedByCreator + `' FROM gone`
	var deleted bool
	// A transaction, so a delete that outlasts ctx is rolled back instead of
	// finishing later with nobody waiting for it.
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, q, code, tokenHash)
		deleted = err == nil && tag.RowsAffected() > 0
		return err
	})
	if err != nil {
		return fmt.Errorf("delete link: %w", err)
	}
	if deleted {
		return nil
	}
	if _, err := s.ByToken(ctx, code, tokenHash); err != nil {
		return err
	}
	return ErrDisabled
}

// HighestID returns the highest id the sequence has given out.
func (s *Links) HighestID(ctx context.Context) (int64, error) {
	var highest int64
	if err := s.pool.QueryRow(ctx, "SELECT last_value FROM links_id_seq").Scan(&highest); err != nil {
		return 0, fmt.Errorf("highest issued id: %w", err)
	}
	return highest, nil
}

// EachCode calls fn for every stored link, oldest first.
func (s *Links) EachCode(ctx context.Context, fn func(id int64, code string)) error {
	rows, err := s.pool.Query(ctx, "SELECT id, code FROM links ORDER BY id")
	if err != nil {
		return fmt.Errorf("reading codes: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var code string
		if err := rows.Scan(&id, &code); err != nil {
			return fmt.Errorf("reading codes: %w", err)
		}
		fn(id, code)
	}
	if err := rows.Err(); err != nil {
		return fmt.Errorf("reading codes: %w", err)
	}
	return nil
}

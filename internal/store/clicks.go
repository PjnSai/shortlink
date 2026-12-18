package store

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ReferrerOther collects referring hosts past the daily limit for a link.
const ReferrerOther = "other"

type DayCount struct {
	LinkID   int64
	Day      time.Time
	Clicks   int64
	Previews int64
}

type RefCount struct {
	LinkID int64
	Day    time.Time
	Host   string
	Clicks int64
}

type Clicks struct {
	pool *pgxpool.Pool
}

func NewClicks(pool *pgxpool.Pool) *Clicks {
	return &Clicks{pool: pool}
}

// Counts for a link deleted since the click are skipped, so one missing
// link can't make the whole batch fail and be retried forever.
const addDays = `
	INSERT INTO click_daily (link_id, day, clicks, previews)
	SELECT u.link_id, u.day, u.clicks, u.previews
	FROM unnest($1::bigint[], $2::date[], $3::bigint[], $4::bigint[]) AS u (link_id, day, clicks, previews)
	WHERE EXISTS (SELECT 1 FROM links WHERE links.id = u.link_id)
	ON CONFLICT (link_id, day) DO UPDATE
	SET clicks = click_daily.clicks + EXCLUDED.clicks,
	    previews = click_daily.previews + EXCLUDED.previews`

// A host is kept if it's already listed for that day or there's still room;
// otherwise its clicks go under "other". That bounds the rows a link can
// gain per day however many hosts send traffic.
const addReferrer = `
	INSERT INTO referrer_daily (link_id, day, host, clicks)
	SELECT $1::bigint, $2::date,
	       CASE WHEN EXISTS (SELECT 1 FROM referrer_daily WHERE link_id = $1 AND day = $2 AND host = $3)
	              OR (SELECT count(*) FROM referrer_daily WHERE link_id = $1 AND day = $2) < $5
	            THEN $3::text ELSE '` + ReferrerOther + `' END,
	       $4::bigint
	WHERE EXISTS (SELECT 1 FROM links WHERE id = $1)
	ON CONFLICT (link_id, day, host) DO UPDATE
	SET clicks = referrer_daily.clicks + EXCLUDED.clicks`

// AddClicks adds the counts in one transaction, so a failed write changes
// nothing and the caller can safely try the same counts again.
func (s *Clicks) AddClicks(ctx context.Context, days []DayCount, refs []RefCount, maxHosts int) error {
	if len(days) == 0 && len(refs) == 0 {
		return nil
	}
	ids := make([]int64, len(days))
	dates := make([]time.Time, len(days))
	clicks := make([]int64, len(days))
	previews := make([]int64, len(days))
	for i, d := range days {
		ids[i], dates[i], clicks[i], previews[i] = d.LinkID, d.Day, d.Clicks, d.Previews
	}

	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, addDays, ids, dates, clicks, previews); err != nil {
			return err
		}
		if len(refs) == 0 {
			return nil
		}
		// Each row's room check has to see the rows before it, so these run
		// one after another in a single round trip.
		var b pgx.Batch
		for _, r := range refs {
			b.Queue(addReferrer, r.LinkID, r.Day, r.Host, r.Clicks, int64(maxHosts))
		}
		return tx.SendBatch(ctx, &b).Close()
	})
	if err != nil {
		return fmt.Errorf("add clicks: %w", err)
	}
	return nil
}

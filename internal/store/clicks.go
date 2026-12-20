package store

import (
	"context"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ReferrerOther collects referring hosts past the daily limits.
// ReferrerDirect is a click with no Referer header.
const (
	ReferrerOther  = "other"
	ReferrerDirect = "direct"
)

// RefLimits bound how many referrer rows a day can add: PerLink for each
// link, and NewSites across the whole site.
type RefLimits struct {
	PerLink  int
	NewSites int
}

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

// A host keeps its own row if it's already listed for that link and day.
// A new one needs room on the link and, unless it's "direct" or "other",
// room in the site-wide count of new rows for the day, which it then adds
// one to. Otherwise its clicks go under "other". The Referer header can be
// faked, so this bounds the rows a day can add however it's filled in.
const addReferrer = `
	WITH known AS (
		SELECT EXISTS (SELECT 1 FROM referrer_daily WHERE link_id = $1 AND day = $2 AND host = $3) AS listed,
		       (SELECT count(*) FROM referrer_daily WHERE link_id = $1 AND day = $2) < $5 AS link_has_room,
		       COALESCE((SELECT value FROM daily_counters
		                 WHERE day = $2 AND name = '` + CounterNewReferrers + `'), 0) < $6 AS site_has_room,
		       $3::text IN ('` + ReferrerDirect + `', '` + ReferrerOther + `') AS bucket
		WHERE EXISTS (SELECT 1 FROM links WHERE id = $1)
	),
	pick AS (
		SELECT CASE WHEN listed OR (link_has_room AND (bucket OR site_has_room))
		            THEN $3::text ELSE '` + ReferrerOther + `' END AS host,
		       NOT listed AND link_has_room AND NOT bucket AND site_has_room AS new_site
		FROM known
	),
	counted AS (
		INSERT INTO daily_counters (day, name, value)
		SELECT $2::date, '` + CounterNewReferrers + `', 1 FROM pick WHERE new_site
		ON CONFLICT (day, name) DO UPDATE SET value = daily_counters.value + 1
	)
	INSERT INTO referrer_daily (link_id, day, host, clicks)
	SELECT $1::bigint, $2::date, host, $4::bigint FROM pick
	ON CONFLICT (link_id, day, host) DO UPDATE
	SET clicks = referrer_daily.clicks + EXCLUDED.clicks`

// AddClicks adds the counts in one transaction, so a failed write changes
// nothing and the caller can safely try the same counts again.
func (s *Clicks) AddClicks(ctx context.Context, days []DayCount, refs []RefCount, limits RefLimits) error {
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
			b.Queue(addReferrer, r.LinkID, r.Day, r.Host, r.Clicks, int64(limits.PerLink), int64(limits.NewSites))
		}
		return tx.SendBatch(ctx, &b).Close()
	})
	if err != nil {
		return fmt.Errorf("add clicks: %w", err)
	}
	return nil
}

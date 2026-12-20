package store

import (
	"context"
	"fmt"
	"testing"
	"time"
)

func readClicks(t *testing.T, s *Links, linkID int64, day time.Time) (clicks, previews int64) {
	t.Helper()
	err := s.pool.QueryRow(context.Background(),
		"SELECT clicks, previews FROM click_daily WHERE link_id = $1 AND day = $2", linkID, day).
		Scan(&clicks, &previews)
	if err != nil {
		t.Fatalf("reading click_daily: %v", err)
	}
	return clicks, previews
}

func readReferrers(t *testing.T, s *Links, linkID int64, day time.Time) map[string]int64 {
	t.Helper()
	rows, err := s.pool.Query(context.Background(),
		"SELECT host, clicks FROM referrer_daily WHERE link_id = $1 AND day = $2", linkID, day)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]int64{}
	for rows.Next() {
		var host string
		var n int64
		if err := rows.Scan(&host, &n); err != nil {
			t.Fatal(err)
		}
		out[host] = n
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return out
}

func TestClicks(t *testing.T) {
	links, _ := newLinkStore(t)
	s := NewClicks(links.pool)
	ctx := context.Background()
	day := time.Date(2026, 12, 17, 0, 0, 0, 0, time.UTC)

	var ids []int64
	for _, code := range []string{"clk0001", "clk0002", "clk0003"} {
		id, err := links.NextID(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := links.Insert(ctx, testLink(id, code), roomy); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	a, b, gone := ids[0], ids[1], ids[2]

	t.Run("counts add up across flushes", func(t *testing.T) {
		days := []DayCount{{LinkID: a, Day: day, Clicks: 3, Previews: 1}}
		refs := []RefCount{{LinkID: a, Day: day, Host: "news.example.org", Clicks: 2}, {LinkID: a, Day: day, Host: "direct", Clicks: 1}}
		for range 2 {
			if err := s.AddClicks(ctx, days, refs, RefLimits{PerLink: 50, NewSites: 1000}); err != nil {
				t.Fatalf("AddClicks: %v", err)
			}
		}
		if c, p := readClicks(t, links, a, day); c != 6 || p != 2 {
			t.Errorf("clicks = %d, previews = %d; want 6 and 2", c, p)
		}
		refsGot := readReferrers(t, links, a, day)
		if refsGot["news.example.org"] != 4 || refsGot["direct"] != 2 {
			t.Errorf("referrers = %v", refsGot)
		}
	})

	t.Run("hosts past the daily limit go under other", func(t *testing.T) {
		var refs []RefCount
		for i := range 6 {
			refs = append(refs, RefCount{LinkID: b, Day: day, Host: fmt.Sprintf("site%d.example", i), Clicks: 1})
		}
		if err := s.AddClicks(ctx, []DayCount{{LinkID: b, Day: day, Clicks: 6}}, refs, RefLimits{PerLink: 3, NewSites: 1000}); err != nil {
			t.Fatal(err)
		}
		// A host already listed keeps its own row even once the link is full.
		more := []RefCount{{LinkID: b, Day: day, Host: "site0.example", Clicks: 5}, {LinkID: b, Day: day, Host: "new.example", Clicks: 1}}
		if err := s.AddClicks(ctx, []DayCount{{LinkID: b, Day: day, Clicks: 6}}, more, RefLimits{PerLink: 3, NewSites: 1000}); err != nil {
			t.Fatal(err)
		}
		got := readReferrers(t, links, b, day)
		want := map[string]int64{"site0.example": 6, "site1.example": 1, "site2.example": 1, ReferrerOther: 4}
		if len(got) != len(want) {
			t.Fatalf("referrers = %v, want %v", got, want)
		}
		for h, n := range want {
			if got[h] != n {
				t.Errorf("referrers = %v, want %v", got, want)
				break
			}
		}
	})

	t.Run("new referrer rows are capped across the whole site", func(t *testing.T) {
		day := time.Date(2026, 12, 18, 0, 0, 0, 0, time.UTC)
		lim := RefLimits{PerLink: 50, NewSites: 2}
		refs := []RefCount{
			{LinkID: a, Day: day, Host: "one.example", Clicks: 1},
			{LinkID: a, Day: day, Host: "two.example", Clicks: 1},
			{LinkID: a, Day: day, Host: "three.example", Clicks: 1},
			{LinkID: a, Day: day, Host: ReferrerDirect, Clicks: 4},
			// The cap is shared, so another link can't add new sites either.
			{LinkID: b, Day: day, Host: "four.example", Clicks: 2},
		}
		if err := s.AddClicks(ctx, nil, refs, lim); err != nil {
			t.Fatal(err)
		}
		// A site already listed keeps counting under its own name.
		more := []RefCount{{LinkID: a, Day: day, Host: "one.example", Clicks: 5}, {LinkID: a, Day: day, Host: "five.example", Clicks: 1}}
		if err := s.AddClicks(ctx, nil, more, lim); err != nil {
			t.Fatal(err)
		}

		gotA := readReferrers(t, links, a, day)
		wantA := map[string]int64{"one.example": 6, "two.example": 1, ReferrerDirect: 4, ReferrerOther: 2}
		if fmt.Sprint(gotA) != fmt.Sprint(wantA) {
			t.Errorf("link a referrers = %v, want %v", gotA, wantA)
		}
		if gotB := readReferrers(t, links, b, day); fmt.Sprint(gotB) != fmt.Sprint(map[string]int64{ReferrerOther: 2}) {
			t.Errorf("link b referrers = %v, want only other", gotB)
		}
		var used int64
		if err := links.pool.QueryRow(ctx, "SELECT value FROM daily_counters WHERE day = $1 AND name = $2", day, CounterNewReferrers).Scan(&used); err != nil {
			t.Fatal(err)
		}
		if used != 2 {
			t.Errorf("new referrer count = %d, want 2 (direct and other don't use it up)", used)
		}
	})

	t.Run("a deleted link is skipped and the rest is written", func(t *testing.T) {
		if _, err := links.pool.Exec(ctx, "DELETE FROM links WHERE id = $1", gone); err != nil {
			t.Fatal(err)
		}
		days := []DayCount{{LinkID: gone, Day: day, Clicks: 1}, {LinkID: a, Day: day, Clicks: 1}}
		refs := []RefCount{{LinkID: gone, Day: day, Host: "direct", Clicks: 1}}
		if err := s.AddClicks(ctx, days, refs, RefLimits{PerLink: 50, NewSites: 1000}); err != nil {
			t.Fatalf("AddClicks with a deleted link: %v", err)
		}
		if c, _ := readClicks(t, links, a, day); c != 7 {
			t.Errorf("clicks for the live link = %d, want 7", c)
		}
		var n int
		if err := links.pool.QueryRow(ctx, "SELECT count(*) FROM referrer_daily WHERE link_id = $1", gone).Scan(&n); err != nil || n != 0 {
			t.Errorf("rows for the deleted link: %d (err %v)", n, err)
		}
	})

	t.Run("deleting a link deletes its stats", func(t *testing.T) {
		if _, err := links.pool.Exec(ctx, "DELETE FROM links WHERE id = $1", b); err != nil {
			t.Fatal(err)
		}
		var n int
		err := links.pool.QueryRow(ctx,
			"SELECT (SELECT count(*) FROM click_daily WHERE link_id = $1) + (SELECT count(*) FROM referrer_daily WHERE link_id = $1)", b).Scan(&n)
		if err != nil || n != 0 {
			t.Errorf("stats rows left = %d (err %v)", n, err)
		}
	})

	t.Run("a failed batch writes nothing", func(t *testing.T) {
		before, _ := readClicks(t, links, a, day)
		days := []DayCount{{LinkID: a, Day: day, Clicks: 1}}
		// An upper-case host breaks the CHECK, so the whole batch rolls back.
		refs := []RefCount{{LinkID: a, Day: day, Host: "Bad.Example", Clicks: 1}}
		if err := s.AddClicks(ctx, days, refs, RefLimits{PerLink: 50, NewSites: 1000}); err == nil {
			t.Fatal("expected the CHECK to refuse an upper-case host")
		}
		if after, _ := readClicks(t, links, a, day); after != before {
			t.Errorf("clicks went from %d to %d after a failed batch", before, after)
		}
	})

	t.Run("negative counts are refused", func(t *testing.T) {
		_, err := links.pool.Exec(ctx, "UPDATE click_daily SET clicks = -1 WHERE link_id = $1", a)
		wantCheckViolation(t, err)
	})
}

package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

func countLinks(t *testing.T, s *Links) int64 {
	t.Helper()
	var n int64
	if err := s.pool.QueryRow(context.Background(), "SELECT count(*) FROM links").Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func counter(t *testing.T, s *Links, day time.Time, name string) int64 {
	t.Helper()
	var n int64
	err := s.pool.QueryRow(context.Background(),
		"SELECT coalesce((SELECT value FROM daily_counters WHERE day = $1 AND name = $2), 0)", day, name).Scan(&n)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

// insertNew takes a fresh id and makes a code from it, so tests don't clash.
func insertNew(t *testing.T, s *Links, prefix string, c Caps) (Link, error) {
	t.Helper()
	id, err := s.NextID(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return s.Insert(context.Background(), testLink(id, fmt.Sprintf("%s%04d", prefix, id%10000)), c)
}

func TestCaps(t *testing.T) {
	s, _ := newLinkStore(t)

	t.Run("one over the daily cap is refused and writes nothing", func(t *testing.T) {
		day := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
		c := Caps{Day: day, Daily: 2, Stored: 1_000_000}
		for range 2 {
			if _, err := insertNew(t, s, "dcp", c); err != nil {
				t.Fatalf("inside the cap: %v", err)
			}
		}
		before := countLinks(t, s)
		if _, err := insertNew(t, s, "dcp", c); !errors.Is(err, ErrDailyCap) {
			t.Fatalf("error = %v, want ErrDailyCap", err)
		}
		if got := countLinks(t, s); got != before {
			t.Errorf("links went from %d to %d after a refused create", before, got)
		}
		if got := counter(t, s, day, CounterLinksCreated); got != 2 {
			t.Errorf("counter = %d, want 2 (the refused create rolled back)", got)
		}
		// The next day starts again.
		c.Day = day.AddDate(0, 0, 1)
		if _, err := insertNew(t, s, "dcp", c); err != nil {
			t.Errorf("next day: %v", err)
		}
	})

	t.Run("parallel creates can't overshoot the daily cap", func(t *testing.T) {
		day := time.Date(2030, 2, 1, 0, 0, 0, 0, time.UTC)
		c := Caps{Day: day, Daily: 20, Stored: 1_000_000}
		var wg sync.WaitGroup
		var mu sync.Mutex
		ok, capped := 0, 0
		for range 60 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				id, err := s.NextID(context.Background())
				if err == nil {
					_, err = s.Insert(context.Background(), testLink(id, fmt.Sprintf("par%04d", id%10000)), c)
				}
				mu.Lock()
				defer mu.Unlock()
				switch {
				case err == nil:
					ok++
				case errors.Is(err, ErrDailyCap):
					capped++
				default:
					t.Errorf("unexpected error: %v", err)
				}
			}()
		}
		wg.Wait()
		if ok != 20 || capped != 40 {
			t.Errorf("%d created and %d refused, want 20 and 40", ok, capped)
		}
		if got := counter(t, s, day, CounterLinksCreated); got != 20 {
			t.Errorf("counter = %d, want 20", got)
		}
	})

	t.Run("stored cap", func(t *testing.T) {
		c := Caps{Day: time.Date(2030, 3, 1, 0, 0, 0, 0, time.UTC), Daily: 1_000_000, Stored: countLinks(t, s) + 1}
		if _, err := insertNew(t, s, "stc", c); err != nil {
			t.Fatalf("last free slot: %v", err)
		}
		if _, err := insertNew(t, s, "stc", c); !errors.Is(err, ErrStorageFull) {
			t.Errorf("error = %v, want ErrStorageFull", err)
		}
		if got := counter(t, s, c.Day, CounterLinksCreated); got != 1 {
			t.Errorf("counter = %d, want 1 (the refused create isn't counted)", got)
		}
	})

	t.Run("caps must be set", func(t *testing.T) {
		if _, err := insertNew(t, s, "nil", Caps{Day: roomy.Day}); err == nil {
			t.Error("insert with zero caps went ahead")
		}
	})

	t.Run("creator hash is stored", func(t *testing.T) {
		id, _ := s.NextID(context.Background())
		in := testLink(id, "crh0001")
		in.CreatorIPHash = bytes.Repeat([]byte{0xab}, 32)
		if _, err := s.Insert(context.Background(), in, roomy); err != nil {
			t.Fatal(err)
		}
		var got []byte
		if err := s.pool.QueryRow(context.Background(), "SELECT creator_ip_hash FROM links WHERE id = $1", id).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, in.CreatorIPHash) {
			t.Errorf("stored hash = %x", got)
		}

		id, _ = s.NextID(context.Background())
		bad := testLink(id, "crh0002")
		bad.CreatorIPHash = []byte("203.0.113.9")
		_, err := s.Insert(context.Background(), bad, roomy)
		wantCheckViolation(t, err)
	})
}

func TestCleanup(t *testing.T) {
	s, migratorURL := newLinkStore(t)
	ctx := context.Background()
	// The app role can't change when a link was made.
	owner := connect(t, migratorURL)
	now := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)

	insert := func(t *testing.T, code string, expires *time.Time, hash []byte) int64 {
		t.Helper()
		id, _ := s.NextID(ctx)
		in := testLink(id, code)
		in.ExpiresAt, in.CreatorIPHash = expires, hash
		if _, err := s.Insert(ctx, in, roomy); err != nil {
			t.Fatal(err)
		}
		return id
	}
	at := func(d time.Duration) *time.Time { when := now.Add(d); return &when }

	t.Run("expired links are deleted in batches with their stats", func(t *testing.T) {
		var old []int64
		for i := range 5 {
			old = append(old, insert(t, fmt.Sprintf("old%04d", i), at(-8*24*time.Hour), nil))
		}
		recent := insert(t, "rec0001", at(-time.Hour), nil)
		never := insert(t, "nev0001", nil, nil)
		if _, err := s.pool.Exec(ctx, "INSERT INTO click_daily (link_id, day, clicks) VALUES ($1, '2026-12-01', 3)", old[0]); err != nil {
			t.Fatal(err)
		}

		n, err := s.DeleteExpired(ctx, now.Add(-7*24*time.Hour), 2)
		if err != nil || n != 5 {
			t.Fatalf("deleted %d, %v; want 5", n, err)
		}
		for _, id := range []int64{recent, never} {
			var ok bool
			_ = s.pool.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM links WHERE id = $1)", id).Scan(&ok)
			if !ok {
				t.Errorf("link %d was deleted but isn't past the grace period", id)
			}
		}
		var stats int
		_ = s.pool.QueryRow(ctx, "SELECT count(*) FROM click_daily WHERE link_id = $1", old[0]).Scan(&stats)
		if stats != 0 {
			t.Error("stats of a deleted link were kept")
		}
		if _, err := s.DeleteExpired(ctx, now, 0); err == nil {
			t.Error("a batch size of 0 was accepted")
		}
	})

	t.Run("creator hashes are cleared after the retention period", func(t *testing.T) {
		hash := bytes.Repeat([]byte{1}, 32)
		oldID := insert(t, "hsh0001", nil, hash)
		newID := insert(t, "hsh0002", nil, hash)
		if _, err := owner.Exec(ctx, "UPDATE links SET created_at = $2 WHERE id = $1", oldID, now.Add(-31*24*time.Hour)); err != nil {
			t.Fatal(err)
		}
		if _, err := owner.Exec(ctx, "UPDATE links SET created_at = $2 WHERE id = $1", newID, now.Add(-29*24*time.Hour)); err != nil {
			t.Fatal(err)
		}

		n, err := s.ClearCreatorHashes(ctx, now.Add(-30*24*time.Hour))
		if err != nil || n != 1 {
			t.Fatalf("cleared %d, %v; want 1", n, err)
		}
		var oldHash, newHash []byte
		_ = s.pool.QueryRow(ctx, "SELECT creator_ip_hash FROM links WHERE id = $1", oldID).Scan(&oldHash)
		_ = s.pool.QueryRow(ctx, "SELECT creator_ip_hash FROM links WHERE id = $1", newID).Scan(&newHash)
		if oldHash != nil || newHash == nil {
			t.Errorf("old hash = %x (want none), recent hash = %x (want kept)", oldHash, newHash)
		}
	})

	t.Run("old daily counters are deleted", func(t *testing.T) {
		cutoff := time.Date(2026, 11, 19, 0, 0, 0, 0, time.UTC)
		for _, day := range []string{"2026-11-18", "2026-11-19", "2026-12-19"} {
			if _, err := s.pool.Exec(ctx, "INSERT INTO daily_counters (day, name, value) VALUES ($1, 'test_counter', 1)", day); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := s.DeleteOldCounters(ctx, cutoff); err != nil {
			t.Fatal(err)
		}
		var left int
		_ = s.pool.QueryRow(ctx, "SELECT count(*) FROM daily_counters WHERE name = 'test_counter'").Scan(&left)
		if left != 2 {
			t.Errorf("%d test counters left, want 2 (the cutoff day and later)", left)
		}
	})
}

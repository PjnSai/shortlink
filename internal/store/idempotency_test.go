package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

const day = 24 * time.Hour

// withKey stores a link made with an idempotency key.
func (db *adminDB) withKey(t *testing.T, code string, key byte, c Caps) (Link, error) {
	t.Helper()
	id, err := db.links.NextID(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	in := testLink(id, code)
	in.ManageTokenHash = hashOf(key)
	in.KeyHash, in.KeyMaxAge = hashOf(key), day
	return db.links.Insert(context.Background(), in, c)
}

func (db *adminDB) mustKey(t *testing.T, code string, key byte) {
	t.Helper()
	if _, err := db.withKey(t, code, key, roomy); err != nil {
		t.Fatal(err)
	}
}

// age makes a link, or its used key, look older than it is.
func (db *adminDB) age(t *testing.T, interval string) {
	t.Helper()
	mustExec(t, db.owner, "UPDATE links SET created_at = now() - interval '"+interval+"'")
	mustExec(t, db.owner, "UPDATE used_idempotency_keys SET made_at = now() - interval '"+interval+"'")
}

func TestIdempotencyKeys(t *testing.T) {
	db := newAdminDB(t)
	ctx := context.Background()
	s := db.links
	fresh := func(t *testing.T) {
		db.clear(t)
		mustExec(t, db.owner, "DELETE FROM used_idempotency_keys")
		mustExec(t, db.owner, "DELETE FROM daily_counters")
	}
	links := func(t *testing.T) int { return db.count(t, "SELECT count(*) FROM links") }
	today := func(t *testing.T) int64 { return counter(t, s, roomy.Day, CounterLinksCreated) }

	t.Run("the same key makes one link", func(t *testing.T) {
		fresh(t)
		made, err := db.withKey(t, "key0001", 1, roomy)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.withKey(t, "key0002", 1, roomy); !errors.Is(err, ErrKeyUsed) {
			t.Fatalf("second create: %v, want ErrKeyUsed", err)
		}
		if links(t) != 1 || today(t) != 1 {
			t.Errorf("links = %d, counted today = %d, want 1 and 1", links(t), today(t))
		}
		got, err := s.ByIdempotencyKey(ctx, hashOf(1), day)
		if err != nil {
			t.Fatal(err)
		}
		if got.Code != "key0001" || got.TargetURL != made.TargetURL || got.Status != StatusActive || got.Deleted || !bytes.Equal(got.ManageTokenHash, hashOf(1)) {
			t.Errorf("found %+v", got)
		}
		if _, err := s.ByIdempotencyKey(ctx, hashOf(2), day); !errors.Is(err, ErrNotFound) {
			t.Errorf("another key: %v, want ErrNotFound", err)
		}
	})

	t.Run("links without a key don't clash", func(t *testing.T) {
		fresh(t)
		db.makeLink(t, "non0001", "a.example", 0, 0)
		db.makeLink(t, "non0002", "a.example", 0, 0)
	})

	t.Run("50 at once make one link", func(t *testing.T) {
		fresh(t)
		invite, err := NewInvites(s.pool).Create(ctx, NewInvite{CodeHash: hashOf(9), MaxUses: 1, ExpiresIn: time.Hour})
		if err != nil {
			t.Fatal(err)
		}
		// A single-use invite and one place left today, so a second link would
		// be refused for those reasons if the key weren't checked first.
		last := Caps{Day: roomy.Day, Daily: 1, Stored: 1}
		results := make([]error, 50)
		var wg sync.WaitGroup
		for i := range results {
			wg.Go(func() {
				id, err := s.NextID(ctx)
				if err != nil {
					results[i] = err
					return
				}
				in := testLink(id, fmt.Sprintf("par%04d", i))
				in.InviteHash, in.KeyHash, in.KeyMaxAge = hashOf(9), hashOf(3), day
				_, results[i] = s.Insert(ctx, in, last)
			})
		}
		wg.Wait()
		made := 0
		for _, err := range results {
			switch {
			case err == nil:
				made++
			case !errors.Is(err, ErrKeyUsed):
				t.Errorf("a repeat got %v, want ErrKeyUsed", err)
			}
		}
		if made != 1 || links(t) != 1 || today(t) != 1 {
			t.Errorf("made %d, stored %d, counted %d; want 1 of each", made, links(t), today(t))
		}
		if n := db.count(t, "SELECT uses FROM invite_codes WHERE id = $1", invite.ID); n != 1 {
			t.Errorf("invite uses = %d, want 1", n)
		}
	})

	t.Run("the pause and blocklist don't hide the first link", func(t *testing.T) {
		fresh(t)
		db.mustKey(t, "pau0001", 1)
		on := true
		if err := NewAdminSettings(s.pool).Change(ctx, SwitchChange{CreationPaused: &on}); err != nil {
			t.Fatal(err)
		}
		if _, err := db.withKey(t, "pau0002", 1, roomy); !errors.Is(err, ErrKeyUsed) {
			t.Errorf("repeat while paused: %v, want ErrKeyUsed", err)
		}
		if _, err := db.withKey(t, "pau0003", 2, roomy); !errors.Is(err, ErrPaused) {
			t.Errorf("new link while paused: %v, want ErrPaused", err)
		}
	})

	t.Run("a create that fails doesn't use up its key", func(t *testing.T) {
		fresh(t)
		db.mustKey(t, "cap0001", 1)
		full := Caps{Day: roomy.Day, Daily: 1, Stored: 100}
		if _, err := db.withKey(t, "cap0002", 2, full); !errors.Is(err, ErrDailyCap) {
			t.Fatalf("got %v, want ErrDailyCap", err)
		}
		if _, err := s.ByIdempotencyKey(ctx, hashOf(2), day); !errors.Is(err, ErrNotFound) {
			t.Errorf("the key was kept: %v", err)
		}
		db.mustKey(t, "cap0003", 2)
	})

	t.Run("free again after 24 hours, before cleanup runs", func(t *testing.T) {
		fresh(t)
		db.mustKey(t, "old0001", 1)
		db.age(t, "23 hours 59 minutes")
		if _, err := db.withKey(t, "old0002", 1, roomy); !errors.Is(err, ErrKeyUsed) {
			t.Errorf("just under 24 hours: %v, want ErrKeyUsed", err)
		}
		db.age(t, "24 hours 1 minute")
		if _, err := s.ByIdempotencyKey(ctx, hashOf(1), day); !errors.Is(err, ErrNotFound) {
			t.Errorf("an old key was found: %v", err)
		}
		db.mustKey(t, "old0003", 1)
		if got, err := s.ByIdempotencyKey(ctx, hashOf(1), day); err != nil || got.Code != "old0003" {
			t.Errorf("found %q, %v; want the new link", got.Code, err)
		}
		if links(t) != 2 {
			t.Errorf("%d links, want both", links(t))
		}
	})

	for name, remove := range map[string]func(code string) error{
		"creator": func(code string) error { return s.Delete(ctx, code, hashOf(1)) },
		"admin":   func(code string) error { return s.DeleteByAdmin(ctx, code) },
	} {
		t.Run("a link deleted by the "+name+" isn't made again", func(t *testing.T) {
			fresh(t)
			db.mustKey(t, "del0001", 1)
			if err := remove("del0001"); err != nil {
				t.Fatal(err)
			}
			got, err := s.ByIdempotencyKey(ctx, hashOf(1), day)
			if err != nil || !got.Deleted || got.TargetURL != "https://example.com/del0001" {
				t.Fatalf("found %+v, %v", got, err)
			}
			if _, err := db.withKey(t, "del0002", 1, roomy); !errors.Is(err, ErrKeyUsed) {
				t.Errorf("repeat: %v, want ErrKeyUsed", err)
			}

			// Erasing the record takes the URL away but not the key.
			records, _, err := s.DeletedPage(ctx, 1, 10)
			if err != nil || len(records) != 1 {
				t.Fatal(records, err)
			}
			if err := s.EraseDeleted(ctx, records[0].ID); err != nil {
				t.Fatal(err)
			}
			got, err = s.ByIdempotencyKey(ctx, hashOf(1), day)
			if err != nil || !got.Deleted || got.TargetURL != "" {
				t.Errorf("after erasing the record: %+v, %v", got, err)
			}
			if _, err := db.withKey(t, "del0003", 1, roomy); !errors.Is(err, ErrKeyUsed) {
				t.Errorf("repeat after erasing: %v, want ErrKeyUsed", err)
			}
			if links(t) != 0 {
				t.Errorf("%d links, want none", links(t))
			}

			db.age(t, "25 hours")
			db.mustKey(t, "del0004", 1)
			// And that one can be deleted too.
			if err := remove("del0004"); err != nil {
				t.Errorf("deleting the next link made with the key: %v", err)
			}
		})
	}

	t.Run("deleting a link without a key keeps none", func(t *testing.T) {
		fresh(t)
		db.makeLink(t, "non0003", "a.example", 0, 0)
		if err := s.Delete(ctx, "non0003", hashOf(1)); err != nil {
			t.Fatal(err)
		}
		if n := db.count(t, "SELECT count(*) FROM deleted_links"); n != 1 {
			t.Errorf("%d records, want 1", n)
		}
		if n := db.count(t, "SELECT count(*) FROM used_idempotency_keys"); n != 0 {
			t.Errorf("%d keys kept, want none", n)
		}
	})

	t.Run("cleanup clears only old keys", func(t *testing.T) {
		fresh(t)
		db.mustKey(t, "cln0001", 1)
		db.mustKey(t, "cln0002", 2)
		if err := s.Delete(ctx, "cln0002", hashOf(2)); err != nil {
			t.Fatal(err)
		}
		db.age(t, "25 hours")
		db.mustKey(t, "cln0003", 3)
		db.mustKey(t, "cln0004", 4)
		if err := s.Delete(ctx, "cln0004", hashOf(4)); err != nil {
			t.Fatal(err)
		}
		n, err := s.ClearOldIdempotencyKeys(ctx, time.Now().Add(-day))
		if err != nil || n != 2 {
			t.Errorf("cleared %d, %v; want 2", n, err)
		}
		if links(t) != 2 || db.count(t, "SELECT count(idempotency_key_hash) FROM links") != 1 ||
			db.count(t, "SELECT count(*) FROM used_idempotency_keys") != 1 {
			t.Error("cleared the wrong ones")
		}
	})

	t.Run("the database allows a key once", func(t *testing.T) {
		fresh(t)
		db.mustKey(t, "unq0001", 1)
		db.mustKey(t, "unq0002", 2)
		if _, err := db.owner.Exec(ctx, "UPDATE links SET idempotency_key_hash = $1", hashOf(1)); err == nil {
			t.Error("two links have the same key")
		}
		if _, err := db.owner.Exec(ctx, "UPDATE links SET idempotency_key_hash = 'short' WHERE code = 'unq0001'"); err == nil {
			t.Error("a key that isn't a SHA-256 was stored")
		}
	})
}

// A create that runs out of time while something holds it up has to be undone,
// or its caller would be told it failed when it hadn't.
func TestSlowCreateIsRolledBack(t *testing.T) {
	db := newAdminDB(t)
	ctx := context.Background()
	db.mustKey(t, "slo0001", 1)

	err := pgx.BeginFunc(ctx, db.links.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "UPDATE daily_counters SET value = value"); err != nil {
			return err
		}
		short, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
		defer cancel()
		in := testLink(1000, "slo0002")
		in.KeyHash, in.KeyMaxAge = hashOf(2), day
		if _, err := db.links.Insert(short, in, roomy); !errors.Is(err, context.DeadlineExceeded) {
			t.Errorf("got %v, want a timeout", err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// The key isn't left locked either, or this would hang.
	short, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	in := testLink(1001, "slo0003")
	in.KeyHash, in.KeyMaxAge = hashOf(2), day
	if _, err := db.links.Insert(short, in, roomy); err != nil {
		t.Errorf("trying again: %v", err)
	}
	if _, err := db.links.ByCode(ctx, "slo0002"); !errors.Is(err, ErrNotFound) {
		t.Errorf("the create finished after its caller had been told it failed: %v", err)
	}
}

// Reusing an old key changes a link that a bulk disable may be locking.
func TestReusingKeysDuringBulkDisables(t *testing.T) {
	db := newAdminDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	db.makeLink(t, "own0001", "a.example", 7, 0)
	var creates, disables sync.WaitGroup
	var done atomic.Bool
	for k := range byte(4) {
		creates.Go(func() {
			for i := range 15 {
				id, err := db.links.NextID(ctx)
				if err != nil {
					t.Error(err)
					return
				}
				in := testLink(id, fmt.Sprintf("b%02d%04d", k, i))
				// No age at all, so every create takes the key from the last one.
				in.CreatorIPHash, in.KeyHash, in.KeyMaxAge = hashOf(7), hashOf(k+1), 0
				if _, err := db.links.Insert(ctx, in, roomy); err != nil {
					t.Errorf("create: %v", err)
				}
			}
		})
	}
	disables.Go(func() {
		for !done.Load() {
			if _, _, err := db.links.BulkDisable(ctx, BulkTarget{CreatorOf: "own0001"}, "x"); err != nil {
				t.Errorf("bulk disable: %v", err)
				return
			}
		}
	})
	creates.Wait()
	done.Store(true)
	disables.Wait()
	if n := db.count(t, "SELECT count(*) FROM links WHERE status = 'disabled'"); n < 10 {
		t.Errorf("only %d links were disabled, so this shows little", n)
	}
}

// The second request has to wait for the first before anything else, or it
// would be refused for an invite the first one has just used up.
func TestSameKeyWaitsForTheFirstRequest(t *testing.T) {
	db := newAdminDB(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err := NewInvites(db.links.pool).Create(ctx, NewInvite{CodeHash: hashOf(9), MaxUses: 1, ExpiresIn: time.Hour}); err != nil {
		t.Fatal(err)
	}
	mustExec(t, db.owner, "INSERT INTO daily_counters (day, name, value) VALUES ('2026-12-19', 'links_created', 0)")

	results := make(chan error, 2)
	create := func(id int64) {
		in := testLink(id, fmt.Sprintf("wai%04d", id))
		in.InviteHash, in.KeyHash, in.KeyMaxAge = hashOf(9), hashOf(3), day
		_, err := db.links.Insert(ctx, in, roomy)
		results <- err
	}
	waiting := func(n int) {
		t.Helper()
		for got := -1; got < n; {
			// As the app, because a role only sees what its own sessions do.
			err := db.appConn.QueryRow(ctx, "SELECT count(*) FROM pg_stat_activity WHERE usename = 'shortlink_app' AND wait_event_type = 'Lock'").Scan(&got)
			if err != nil {
				t.Fatalf("waiting for %d requests, saw %d: %v", n, got, err)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
	// Holding the counter stops the first one after it has used the invite.
	err := pgx.BeginFunc(ctx, db.owner, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "UPDATE daily_counters SET value = value"); err != nil {
			return err
		}
		go create(1)
		waiting(1)
		go create(2)
		waiting(2)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if first, second := <-results, <-results; first != nil || !errors.Is(second, ErrKeyUsed) {
		t.Errorf("got %v and %v, want the first made and ErrKeyUsed", first, second)
	}
}

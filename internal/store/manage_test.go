package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

func hashOf(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

func insertWithToken(t *testing.T, s *Links, code string, tokenHash []byte) Link {
	t.Helper()
	id, err := s.NextID(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	in := testLink(id, code)
	in.ManageTokenHash = tokenHash
	l, err := s.Insert(context.Background(), in, roomy)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func TestManage(t *testing.T) {
	s, _ := newLinkStore(t)
	ctx := context.Background()

	t.Run("one link's token is no use on another", func(t *testing.T) {
		insertWithToken(t, s, "tokA001", hashOf(1))
		insertWithToken(t, s, "tokB001", hashOf(2))
		if l, err := s.ByToken(ctx, "tokA001", hashOf(1)); err != nil || l.Code != "tokA001" {
			t.Fatalf("right token: %+v, %v", l, err)
		}
		for name, err := range map[string]error{
			"read":    func() error { _, err := s.ByToken(ctx, "tokB001", hashOf(1)); return err }(),
			"rotate":  s.RotateToken(ctx, "tokB001", hashOf(1), hashOf(9)),
			"delete":  s.Delete(ctx, "tokB001", hashOf(1)),
			"unknown": s.Delete(ctx, "nope001", hashOf(1)),
		} {
			if !errors.Is(err, ErrNotFound) {
				t.Errorf("%s: error = %v, want ErrNotFound", name, err)
			}
		}
		if _, err := s.ByToken(ctx, "tokB001", hashOf(2)); err != nil {
			t.Errorf("link B was changed: %v", err)
		}
	})

	t.Run("rotating stops the old token at once", func(t *testing.T) {
		insertWithToken(t, s, "rot0001", hashOf(3))
		if err := s.RotateToken(ctx, "rot0001", hashOf(3), hashOf(4)); err != nil {
			t.Fatal(err)
		}
		if _, err := s.ByToken(ctx, "rot0001", hashOf(3)); !errors.Is(err, ErrNotFound) {
			t.Errorf("old token: %v, want ErrNotFound", err)
		}
		if _, err := s.ByToken(ctx, "rot0001", hashOf(4)); err != nil {
			t.Errorf("new token: %v", err)
		}
		if err := s.RotateToken(ctx, "rot0001", hashOf(3), hashOf(5)); !errors.Is(err, ErrNotFound) {
			t.Errorf("rotating with the old token: %v, want ErrNotFound", err)
		}
	})

	t.Run("deleting removes the link and its stats", func(t *testing.T) {
		l := insertWithToken(t, s, "del0001", hashOf(5))
		if _, err := s.pool.Exec(ctx, "INSERT INTO click_daily (link_id, day, clicks) VALUES ($1, '2026-12-01', 3)", l.ID); err != nil {
			t.Fatal(err)
		}
		if err := s.Delete(ctx, "del0001", hashOf(5)); err != nil {
			t.Fatal(err)
		}
		if _, err := s.ByCode(ctx, "del0001"); !errors.Is(err, ErrNotFound) {
			t.Errorf("after deleting: %v, want ErrNotFound", err)
		}
		var left int
		if err := s.pool.QueryRow(ctx, "SELECT count(*) FROM click_daily WHERE link_id = $1", l.ID).Scan(&left); err != nil || left != 0 {
			t.Errorf("%d stats rows left, %v", left, err)
		}
	})

	t.Run("a disabled link can be seen but not deleted", func(t *testing.T) {
		insertWithToken(t, s, "dis0001", hashOf(6))
		if err := s.SetStatus(ctx, "dis0001", StatusDisabled); err != nil {
			t.Fatal(err)
		}
		if err := s.Delete(ctx, "dis0001", hashOf(6)); !errors.Is(err, ErrDisabled) {
			t.Errorf("error = %v, want ErrDisabled", err)
		}
		if l, err := s.ByToken(ctx, "dis0001", hashOf(6)); err != nil || l.Status != StatusDisabled {
			t.Errorf("got %+v, %v", l, err)
		}
		// Without the token, nobody learns that it's disabled.
		if err := s.Delete(ctx, "dis0001", hashOf(7)); !errors.Is(err, ErrNotFound) {
			t.Errorf("wrong token: %v, want ErrNotFound", err)
		}
	})

	t.Run("stats", func(t *testing.T) {
		l := insertWithToken(t, s, "sta0001", hashOf(8))
		empty, err := s.Stats(ctx, l.ID, roomy.Day, 10)
		if err != nil || empty.Clicks != 0 || len(empty.Days) != 0 || len(empty.Referrers) != 0 {
			t.Fatalf("no clicks yet: %+v, %v", empty, err)
		}

		from := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
		old, next := from.AddDate(0, 0, -1), from.AddDate(0, 0, 1)
		err = NewClicks(s.pool).AddClicks(ctx,
			[]DayCount{{l.ID, old, 100, 7}, {l.ID, from, 5, 1}, {l.ID, next, 2, 0}},
			[]RefCount{{l.ID, old, "old.example", 100}, {l.ID, from, "b.example", 2}, {l.ID, next, "b.example", 1}, {l.ID, from, "a.example", 1}, {l.ID, from, "c.example", 1}},
			RefLimits{PerLink: 50, NewSites: 1000})
		if err != nil {
			t.Fatal(err)
		}
		got, err := s.Stats(ctx, l.ID, from, 2)
		if err != nil {
			t.Fatal(err)
		}
		if got.Clicks != 107 || got.Previews != 8 {
			t.Errorf("totals = %d and %d, want 107 and 8 since the link was made", got.Clicks, got.Previews)
		}
		if len(got.Days) != 2 || !got.Days[0].Day.Equal(from) || got.Days[0].Clicks != 5 || got.Days[1].Clicks != 2 {
			t.Errorf("days = %+v", got.Days)
		}
		if want := []RefTotal{{"b.example", 3}, {"a.example", 1}}; fmt.Sprint(got.Referrers) != fmt.Sprint(want) {
			t.Errorf("referrers = %v, want %v", got.Referrers, want)
		}
	})
}

func TestStoredCodesAndHighestID(t *testing.T) {
	s, _ := newLinkStore(t)
	ctx := context.Background()
	read := func() (ids []int64, codes []string) {
		t.Helper()
		if err := s.EachCode(ctx, func(id int64, code string) { ids, codes = append(ids, id), append(codes, code) }); err != nil {
			t.Fatal(err)
		}
		return ids, codes
	}
	if ids, _ := read(); len(ids) != 0 {
		t.Fatalf("empty database gave %v", ids)
	}
	first := insertWithToken(t, s, "iss0001", hashOf(1))
	second := insertWithToken(t, s, "iss0002", hashOf(1))
	// Taken but never stored, as when a create is refused.
	unused, err := s.NextID(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if highest, err := s.HighestID(ctx); err != nil || highest != unused {
		t.Errorf("highest = %d, %v; want %d", highest, err, unused)
	}
	ids, codes := read()
	if fmt.Sprint(ids) != fmt.Sprint([]int64{first.ID, second.ID}) || fmt.Sprint(codes) != "[iss0001 iss0002]" {
		t.Errorf("got %v %v", ids, codes)
	}
}

func TestSlowDeleteIsRolledBack(t *testing.T) {
	s, _ := newLinkStore(t)
	ctx := context.Background()
	insertWithToken(t, s, "slo0001", hashOf(1))

	// Something else is holding the row until after the time limit.
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "UPDATE links SET status = status WHERE code = 'slo0001'"); err != nil {
			return err
		}
		short, cancel := context.WithTimeout(ctx, 100*time.Millisecond)
		defer cancel()
		if err := s.Delete(short, "slo0001", hashOf(1)); err == nil {
			t.Error("the delete didn't time out")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(200 * time.Millisecond)
	if _, err := s.ByCode(ctx, "slo0001"); err != nil {
		t.Errorf("the delete finished after its caller had been told it failed: %v", err)
	}
}

func TestCodegenKeyRecord(t *testing.T) {
	s, _ := newLinkStore(t)
	set := NewSettings(s.pool)
	ctx := context.Background()

	if _, _, ok, err := set.CodegenKey(ctx); ok || err != nil {
		t.Fatalf("before saving: %v, %v", ok, err)
	}
	if err := set.SaveCodegenKey(ctx, "aaa", true); err != nil {
		t.Fatal(err)
	}
	if err := set.SaveCodegenKey(ctx, "bbb", false); err != nil {
		t.Fatal(err)
	}
	if fp, mixed, ok, err := set.CodegenKey(ctx); fp != "aaa" || !mixed || !ok || err != nil {
		t.Errorf("got %q %v %v %v; want the first one kept", fp, mixed, ok, err)
	}

	// A damaged value must never pass for a good one.
	if _, err := s.pool.Exec(ctx, "UPDATE settings SET value = '3' WHERE key = 'codegen_key'"); err != nil {
		t.Fatal(err)
	}
	if fp, mixed, ok, err := set.CodegenKey(ctx); fp != "" || !mixed || !ok || err != nil {
		t.Errorf("damaged value gave %q %v %v %v", fp, mixed, ok, err)
	}
}

func TestInvites(t *testing.T) {
	s, _ := newLinkStore(t)
	inv := NewInvites(s.pool)
	ctx := context.Background()

	create := func(t *testing.T, hash byte, uses int) Invite {
		t.Helper()
		i, err := inv.Create(ctx, NewInvite{CodeHash: hashOf(hash), Label: "test", MaxUses: uses, ExpiresIn: time.Hour})
		if err != nil {
			t.Fatal(err)
		}
		return i
	}
	insert := func(code string, hash byte, c Caps) (Link, error) {
		id, err := s.NextID(ctx)
		if err != nil {
			return Link{}, err
		}
		in := testLink(id, code)
		in.InviteHash = hashOf(hash)
		return s.Insert(ctx, in, c)
	}
	find := func(t *testing.T, id int64) Invite {
		t.Helper()
		list, err := inv.List(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, i := range list {
			if i.ID == id {
				return i
			}
		}
		t.Fatalf("invite %d isn't listed", id)
		return Invite{}
	}

	t.Run("a use is counted and the link remembers the code", func(t *testing.T) {
		i := create(t, 1, 2)
		if left := time.Until(i.ExpiresAt); left < 55*time.Minute || left > 65*time.Minute {
			t.Errorf("expires in %v, want an hour", left)
		}
		l, err := insert("inv0001", 1, roomy)
		if err != nil {
			t.Fatal(err)
		}
		var from int64
		if err := s.pool.QueryRow(ctx, "SELECT invite_id FROM links WHERE id = $1", l.ID).Scan(&from); err != nil || from != i.ID {
			t.Errorf("invite_id = %d, %v; want %d", from, err, i.ID)
		}
		if got := find(t, i.ID); got.Uses != 1 || got.State != InviteActive || got.Label != "test" {
			t.Errorf("listed as %+v", got)
		}
	})

	t.Run("wrong, expired, revoked and used-up codes are refused", func(t *testing.T) {
		expired, revoked, used := create(t, 11, 5), create(t, 12, 5), create(t, 13, 1)
		if _, err := s.pool.Exec(ctx, "UPDATE invite_codes SET expires_at = now() - interval '1 second' WHERE id = $1", expired.ID); err != nil {
			t.Fatal(err)
		}
		if err := inv.Revoke(ctx, revoked.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := insert("inv0002", 13, roomy); err != nil {
			t.Fatal(err)
		}
		before := countLinks(t, s)
		counted := counter(t, s, roomy.Day, CounterLinksCreated)
		for _, hash := range []byte{99, 11, 12, 13} {
			if _, err := insert("inv0003", hash, roomy); !errors.Is(err, ErrInviteInvalid) {
				t.Errorf("code %d: error = %v, want ErrInviteInvalid", hash, err)
			}
		}
		if countLinks(t, s) != before || counter(t, s, roomy.Day, CounterLinksCreated) != counted {
			t.Error("a refused create wrote something")
		}
		for id, state := range map[int64]string{expired.ID: InviteExpired, revoked.ID: InviteRevoked, used.ID: InviteUsedUp} {
			if got := find(t, id); got.State != state {
				t.Errorf("invite %d listed as %q, want %q", id, got.State, state)
			}
		}
	})

	t.Run("a create that fails gives the use back", func(t *testing.T) {
		i := create(t, 21, 5)
		if _, err := insert("inv0001", 21, roomy); !errors.Is(err, ErrCodeTaken) {
			t.Fatalf("error = %v, want ErrCodeTaken", err)
		}
		full := Caps{Day: roomy.Day, Daily: 1, Stored: 1_000_000}
		if _, err := insert("inv0004", 21, full); !errors.Is(err, ErrDailyCap) {
			t.Fatalf("error = %v, want ErrDailyCap", err)
		}
		if got := find(t, i.ID); got.Uses != 0 {
			t.Errorf("uses = %d after two failed creates, want 0", got.Uses)
		}
	})

	t.Run("parallel use can't pass the maximum", func(t *testing.T) {
		i := create(t, 31, 10)
		var wg sync.WaitGroup
		errs := make(chan error, 40)
		for n := range 40 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, err := insert(fmt.Sprintf("ipar%03d", n), 31, roomy)
				errs <- err
			}()
		}
		wg.Wait()
		close(errs)
		made := 0
		for err := range errs {
			if err == nil {
				made++
			} else if !errors.Is(err, ErrInviteInvalid) {
				t.Errorf("unexpected error: %v", err)
			}
		}
		if got := find(t, i.ID); made != 10 || got.Uses != 10 {
			t.Errorf("%d links made and %d uses counted, want 10 and 10", made, got.Uses)
		}
	})

	t.Run("revoking", func(t *testing.T) {
		i := create(t, 41, 5)
		revokedAt := func() (at time.Time) {
			if err := inv.Revoke(ctx, i.ID); err != nil {
				t.Fatal(err)
			}
			if err := s.pool.QueryRow(ctx, "SELECT revoked_at FROM invite_codes WHERE id = $1", i.ID).Scan(&at); err != nil {
				t.Fatal(err)
			}
			return at
		}
		if first := revokedAt(); !revokedAt().Equal(first) {
			t.Error("revoking twice moved the date")
		}
		if err := inv.Revoke(ctx, 999999); !errors.Is(err, ErrInviteNotFound) {
			t.Errorf("unknown id: %v, want ErrInviteNotFound", err)
		}
	})

	t.Run("the database refuses bad rows", func(t *testing.T) {
		for _, bad := range []NewInvite{
			{CodeHash: []byte("ABCD-EFGH"), MaxUses: 1, ExpiresIn: time.Hour},
			{CodeHash: hashOf(51), MaxUses: 0, ExpiresIn: time.Hour},
		} {
			_, err := inv.Create(ctx, bad)
			wantCheckViolation(t, err)
		}
		_, err := inv.Create(ctx, NewInvite{CodeHash: hashOf(1), MaxUses: 1, ExpiresIn: time.Hour})
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "23505" {
			t.Errorf("same code twice: %v, want a unique violation (23505)", err)
		}
	})
}

func TestInviteModeSetting(t *testing.T) {
	links, _ := newLinkStore(t)
	s := NewSettings(links.pool)
	ctx := context.Background()

	if on, err := s.InviteMode(ctx); err != nil || on != nil {
		t.Fatalf("never set: %v, %v; want nil", on, err)
	}
	for _, want := range []bool{true, false, true} {
		if err := s.SetInviteMode(ctx, want); err != nil {
			t.Fatal(err)
		}
		if on, err := s.InviteMode(ctx); err != nil || on == nil || *on != want {
			t.Errorf("after setting %v got %v, %v", want, on, err)
		}
	}
	if _, err := links.pool.Exec(ctx, `UPDATE settings SET value = '"off"'`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.InviteMode(ctx); err == nil {
		t.Error("a value that isn't true or false was accepted")
	}
}

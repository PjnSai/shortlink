package store

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// makeLink stores a link to a host. creator and invite can be zero.
func (db *adminDB) makeLink(t *testing.T, code, host string, creator byte, invite int64) {
	t.Helper()
	ctx := context.Background()
	id, err := db.links.NextID(ctx)
	if err != nil {
		t.Fatal(err)
	}
	in := testLink(id, code)
	in.TargetHost, in.TargetURL, in.ManageTokenHash = host, "https://"+host+"/"+code, hashOf(1)
	if creator != 0 {
		in.CreatorIPHash = hashOf(creator)
	}
	if _, err := db.links.Insert(ctx, in, roomy); err != nil {
		t.Fatal(err)
	}
	if invite != 0 {
		if _, err := db.owner.Exec(ctx, "UPDATE links SET invite_id = $2 WHERE code = $1", code, invite); err != nil {
			t.Fatal(err)
		}
	}
}

// clear starts again with no links or history.
func (db *adminDB) clear(t *testing.T) {
	t.Helper()
	for _, table := range []string{"links", "deleted_links", "blocked_domains", "unblocked_domains", "settings", "invite_codes", "audit_log"} {
		mustExec(t, db.owner, "DELETE FROM "+table)
	}
}

// active lists the links that still redirect.
func (db *adminDB) active(t *testing.T) string {
	t.Helper()
	var codes string
	err := db.owner.QueryRow(context.Background(),
		"SELECT COALESCE(string_agg(code, ' ' ORDER BY code), '') FROM links WHERE status = 'active'").Scan(&codes)
	if err != nil {
		t.Fatal(err)
	}
	return codes
}

func (db *adminDB) audited(t *testing.T, action, target, details string) {
	t.Helper()
	const q = "SELECT count(*) FROM audit_log WHERE kind = 'important' AND actor = 'admin' AND action = $1 AND target = $2 AND details = $3::text::jsonb"
	if n := db.count(t, q, action, target, details); n != 1 {
		t.Errorf("%d entries for %s %q %s, want 1", n, action, target, details)
	}
}

func TestDisableHoldAndDelete(t *testing.T) {
	db := newAdminDB(t)
	ctx := context.Background()
	s := db.links
	const day = 24 * time.Hour

	t.Run("disabling twice keeps the first date", func(t *testing.T) {
		db.clear(t)
		db.makeLink(t, "one0001", "a.example", 0, 0)
		if err := s.Disable(ctx, "one0001", "phishing"); err != nil {
			t.Fatal(err)
		}
		mustExec(t, db.owner, "UPDATE links SET disabled_at = disabled_at - interval '5 days'")
		if err := s.Disable(ctx, "one0001", "malware"); err != nil {
			t.Fatal(err)
		}
		if db.count(t, "SELECT count(*) FROM links WHERE disabled_at < now() - interval '4 days' AND disabled_reason = 'malware'") != 1 {
			t.Error("the date moved or the reason didn't")
		}
	})

	t.Run("enabling clears the dates", func(t *testing.T) {
		if err := s.Hold(ctx, "one0001", 200*day, "police request"); err != nil {
			t.Fatal(err)
		}
		if err := s.Enable(ctx, "one0001"); err != nil {
			t.Fatal(err)
		}
		if db.count(t, `SELECT count(*) FROM links WHERE status = 'active' AND disabled_at IS NULL AND disabled_reason IS NULL
			AND hold_until IS NULL AND hold_reason IS NULL`) != 1 {
			t.Error("something was left behind")
		}
		db.audited(t, "link_hold", "one0001", `{"days": 200}`)
		db.audited(t, "link_enable", "one0001", `{}`)
	})

	t.Run("only a disabled link can be enabled or held", func(t *testing.T) {
		for name, err := range map[string]error{
			"enable": s.Enable(ctx, "one0001"), "hold": s.Hold(ctx, "one0001", 200*day, "x"), "release": s.ReleaseHold(ctx, "one0001"),
		} {
			if !errors.Is(err, ErrNotDisabled) {
				t.Errorf("%s an active link: %v", name, err)
			}
		}
		for name, err := range map[string]error{
			"disable": s.Disable(ctx, "nope123", "x"), "enable": s.Enable(ctx, "nope123"),
			"hold": s.Hold(ctx, "nope123", 200*day, "x"), "delete": s.DeleteByAdmin(ctx, "nope123"),
		} {
			if !errors.Is(err, ErrNotFound) {
				t.Errorf("%s an unknown link: %v", name, err)
			}
		}
	})

	t.Run("a hold can't pass a year", func(t *testing.T) {
		if err := s.Disable(ctx, "one0001", "x"); err != nil {
			t.Fatal(err)
		}
		if err := s.Hold(ctx, "one0001", 365*day, "x"); err != nil {
			t.Errorf("365 days: %v", err)
		}
		wantCheckViolation(t, s.Hold(ctx, "one0001", 366*day, "x"))
	})

	t.Run("a held link can't be deleted until it's released", func(t *testing.T) {
		if err := s.DeleteByAdmin(ctx, "one0001"); !errors.Is(err, ErrOnHold) {
			t.Fatalf("error = %v, want ErrOnHold", err)
		}
		if err := s.ReleaseHold(ctx, "one0001"); err != nil {
			t.Fatal(err)
		}
		if err := s.DeleteByAdmin(ctx, "one0001"); err != nil {
			t.Fatal(err)
		}
		db.audited(t, "link_delete", "one0001", `{}`)
	})

	t.Run("both kinds of delete leave a record", func(t *testing.T) {
		db.makeLink(t, "two0002", "b.example", 0, 0)
		if err := s.Delete(ctx, "two0002", hashOf(1)); err != nil {
			t.Fatal(err)
		}
		records, more, err := s.DeletedPage(ctx, 1, 1)
		if err != nil || !more || len(records) != 1 {
			t.Fatalf("page 1 = %+v, %v, %v", records, more, err)
		}
		if r := records[0]; r.Code != "two0002" || r.TargetURL != "https://b.example/two0002" || r.DeletedBy != "creator" ||
			r.CreatedAt.IsZero() || r.DeletedAt.Before(r.CreatedAt) {
			t.Errorf("creator's delete = %+v", r)
		}
		records, more, err = s.DeletedPage(ctx, 2, 1)
		if err != nil || more || len(records) != 1 || records[0].Code != "one0001" || records[0].DeletedBy != "admin" {
			t.Errorf("page 2 = %+v, %v, %v", records, more, err)
		}
	})

	t.Run("a refused delete leaves no record", func(t *testing.T) {
		db.clear(t)
		db.makeLink(t, "thr0003", "c.example", 0, 0)
		if err := s.Delete(ctx, "thr0003", hashOf(9)); !errors.Is(err, ErrNotFound) {
			t.Errorf("wrong token: %v", err)
		}
		if err := s.Disable(ctx, "thr0003", "x"); err != nil {
			t.Fatal(err)
		}
		if err := s.Delete(ctx, "thr0003", hashOf(1)); !errors.Is(err, ErrDisabled) {
			t.Errorf("disabled: %v", err)
		}
		if n := db.count(t, "SELECT count(*) FROM deleted_links"); n != 0 {
			t.Errorf("%d records", n)
		}
	})

	t.Run("no record, no delete", func(t *testing.T) {
		db.clear(t)
		db.makeLink(t, "fou0004", "d.example", 0, 0)
		mustExec(t, db.owner, "REVOKE INSERT (code, target_url, created_at, deleted_by) ON deleted_links FROM shortlink_app")
		t.Cleanup(func() {
			mustExec(t, db.owner, "GRANT INSERT (code, target_url, created_at, deleted_by) ON deleted_links TO shortlink_app")
		})
		if s.Delete(ctx, "fou0004", hashOf(1)) == nil || s.DeleteByAdmin(ctx, "fou0004") == nil {
			t.Error("deleted without a record")
		}
		if db.active(t) != "fou0004" {
			t.Error("the link has gone")
		}
	})

	t.Run("a record can be erased by hand", func(t *testing.T) {
		if err := s.DeleteByAdmin(ctx, "fou0004"); err != nil {
			t.Fatal(err)
		}
		records, _, err := s.DeletedPage(ctx, 1, 10)
		if err != nil || len(records) != 1 {
			t.Fatal(records, err)
		}
		id := records[0].ID
		if code, err := s.DeletedCode(ctx, id); err != nil || code != "fou0004" {
			t.Errorf("code = %q, %v", code, err)
		}
		if err := s.EraseDeleted(ctx, id); err != nil {
			t.Fatal(err)
		}
		if err := s.EraseDeleted(ctx, id); !errors.Is(err, ErrNotFound) {
			t.Errorf("erasing twice: %v", err)
		}
		if _, err := s.DeletedCode(ctx, id); !errors.Is(err, ErrNotFound) {
			t.Errorf("code of an erased record: %v", err)
		}
		db.audited(t, "deleted_link_erase", fmt.Sprint(id), `{}`)
	})
}

func TestBulkDisable(t *testing.T) {
	db := newAdminDB(t)
	ctx := context.Background()
	s := db.links
	inv := NewAdminInvites(s.pool)

	t.Run("by domain covers subdomains and nothing that only looks like one", func(t *testing.T) {
		db.clear(t)
		for code, host := range map[string]string{
			"dom0001": "evil.example", "dom0002": "a.b.evil.example", "dom0003": "notevil.example",
			"dom0004": "evil.example.org", "dom0005": "example",
		} {
			db.makeLink(t, code, host, 0, 0)
		}
		target := BulkTarget{Domain: "evil.example"}
		if n, err := s.CountBulk(ctx, target); err != nil || n != 2 {
			t.Errorf("count = %d, %v; want 2", n, err)
		}
		if db.active(t) != "dom0001 dom0002 dom0003 dom0004 dom0005" || db.count(t, "SELECT count(*) FROM blocked_domains") != 0 ||
			db.count(t, "SELECT count(*) FROM audit_log") != 0 {
			t.Error("counting changed something")
		}

		id, codes, err := s.BulkDisable(ctx, target, "phishing")
		slices.Sort(codes)
		if err != nil || id == 0 || !slices.Equal(codes, []string{"dom0001", "dom0002"}) {
			t.Fatalf("got %d %v %v", id, codes, err)
		}
		if got := db.active(t); got != "dom0003 dom0004 dom0005" {
			t.Errorf("still active: %s", got)
		}
		blockID := fmt.Sprint(db.count(t, "SELECT id FROM blocked_domains"))
		db.audited(t, "bulk_disable", blockID, `{"by": "domain", "links": 2}`)
		in := testLink(900001, "new0001")
		in.Domains = []string{"x.evil.example", "evil.example", "example"}
		if _, err := s.Insert(ctx, in, roomy); !errors.Is(err, ErrBlocked) {
			t.Errorf("a new link to the domain: %v, want ErrBlocked", err)
		}

		// Undoing leaves the block; that's lifted by itself.
		undone, held, err := s.UndoBulk(ctx, id)
		if err != nil || len(undone) != 2 || held != 0 {
			t.Fatalf("undo = %v, %d, %v", undone, held, err)
		}
		if blocked, unblocked, err := s.BlockedDomains(ctx); err != nil || len(unblocked) != 0 || len(blocked) != 1 || blocked[0].Domain != "evil.example" || blocked[0].Reason != "phishing" {
			t.Errorf("blocked = %+v, %v", blocked, err)
		}
		if err := s.UnblockDomain(ctx, "evil.example"); err != nil {
			t.Fatal(err)
		}
		if err := s.UnblockDomain(ctx, "evil.example"); !errors.Is(err, ErrNotFound) {
			t.Errorf("unblocking twice: %v", err)
		}
		// The log has the id, and the record says which domain that was.
		db.audited(t, "domain_unblock", blockID, `{}`)
		blocked, unblocked, err := s.BlockedDomains(ctx)
		if err != nil || len(blocked) != 0 || len(unblocked) != 1 {
			t.Fatalf("after unblocking: %+v, %+v, %v", blocked, unblocked, err)
		}
		if u := unblocked[0]; fmt.Sprint(u.ID) != blockID || u.Domain != "evil.example" || u.Reason != "phishing" || u.UnblockedAt == nil || u.UnblockedAt.Before(u.AddedAt) {
			t.Errorf("record = %+v", u)
		}
		if n := db.count(t, "SELECT count(*) FROM audit_log WHERE target || details::text LIKE '%evil%'"); n != 0 {
			t.Errorf("%d audit entries name the domain", n)
		}
		if _, err := s.Insert(ctx, in, roomy); err != nil {
			t.Errorf("a new link after unblocking: %v", err)
		}
	})

	t.Run("by invite also revokes it", func(t *testing.T) {
		db.clear(t)
		var ids []int64
		for n := range 2 {
			i, err := inv.Create(ctx, NewInvite{CodeHash: hashOf(byte(20 + n)), MaxUses: 5, ExpiresIn: time.Hour})
			if err != nil {
				t.Fatal(err)
			}
			ids = append(ids, i.ID)
		}
		db.makeLink(t, "inv0001", "a.example", 0, ids[0])
		db.makeLink(t, "inv0002", "a.example", 0, ids[1])
		db.makeLink(t, "inv0003", "a.example", 0, 0)
		id, codes, err := s.BulkDisable(ctx, BulkTarget{InviteID: ids[0]}, "leaked")
		if err != nil || !slices.Equal(codes, []string{"inv0001"}) || db.active(t) != "inv0002 inv0003" {
			t.Fatalf("got %v %v, active %s", codes, err, db.active(t))
		}
		if db.count(t, "SELECT count(*) FROM invite_codes WHERE revoked_at IS NOT NULL AND id = $1", ids[0]) != 1 ||
			db.count(t, "SELECT count(*) FROM invite_codes WHERE revoked_at IS NOT NULL") != 1 {
			t.Error("the wrong invites are revoked")
		}
		if _, _, err := s.UndoBulk(ctx, id); err != nil {
			t.Fatal(err)
		}
		if db.count(t, "SELECT count(*) FROM invite_codes WHERE revoked_at IS NOT NULL") != 1 {
			t.Error("undoing gave the invite back")
		}
		if _, _, err := s.BulkDisable(ctx, BulkTarget{InviteID: 999999}, "x"); !errors.Is(err, ErrInviteNotFound) {
			t.Errorf("unknown invite: %v", err)
		}
	})

	t.Run("by creator", func(t *testing.T) {
		db.clear(t)
		db.makeLink(t, "cre0001", "a.example", 7, 0)
		db.makeLink(t, "cre0002", "b.example", 7, 0)
		db.makeLink(t, "cre0003", "c.example", 8, 0)
		db.makeLink(t, "cre0004", "d.example", 0, 0)
		if n, err := s.CountBulk(ctx, BulkTarget{CreatorOf: "cre0001"}); err != nil || n != 2 {
			t.Errorf("count = %d, %v", n, err)
		}
		if _, codes, err := s.BulkDisable(ctx, BulkTarget{CreatorOf: "cre0001"}, "spam"); err != nil || len(codes) != 2 || db.active(t) != "cre0003 cre0004" {
			t.Errorf("got %v %v, active %s", codes, err, db.active(t))
		}
		db.audited(t, "bulk_disable", "cre0001", `{"by": "creator", "links": 2}`)
		// Links with no hash must never count as one creator.
		if _, _, err := s.BulkDisable(ctx, BulkTarget{CreatorOf: "cre0004"}, "x"); !errors.Is(err, ErrNoCreator) {
			t.Errorf("no hash: %v", err)
		}
		if _, _, err := s.BulkDisable(ctx, BulkTarget{CreatorOf: "nope123"}, "x"); !errors.Is(err, ErrNotFound) {
			t.Errorf("unknown link: %v", err)
		}
		if _, _, err := s.BulkDisable(ctx, BulkTarget{}, "x"); err == nil {
			t.Error("no target was accepted")
		}
	})

	t.Run("undo only brings back what that action disabled", func(t *testing.T) {
		db.clear(t)
		for n := range 5 {
			db.makeLink(t, fmt.Sprintf("und000%d", n), "evil.example", 0, 0)
		}
		db.makeLink(t, "und0009", "other.example", 0, 0)
		if err := s.Disable(ctx, "und0000", "before"); err != nil {
			t.Fatal(err)
		}
		first, codes, err := s.BulkDisable(ctx, BulkTarget{Domain: "evil.example"}, "phishing")
		if err != nil || len(codes) != 4 {
			t.Fatal(codes, err)
		}
		second, _, err := s.BulkDisable(ctx, BulkTarget{Domain: "other.example"}, "spam")
		if err != nil {
			t.Fatal(err)
		}
		if err := s.Disable(ctx, "und0001", "worse than thought"); err != nil {
			t.Fatal(err)
		}
		if err := s.Hold(ctx, "und0002", 200*24*time.Hour, "police request"); err != nil {
			t.Fatal(err)
		}
		undone, held, err := s.UndoBulk(ctx, first)
		slices.Sort(undone)
		if err != nil || held != 1 || !slices.Equal(undone, []string{"und0003", "und0004"}) {
			t.Fatalf("undo = %v, %d, %v", undone, held, err)
		}
		if got := db.active(t); got != "und0003 und0004" {
			t.Errorf("active = %s", got)
		}
		db.audited(t, "bulk_undo", fmt.Sprint(first), `{"links": 2, "held": 1}`)
		if _, _, err := s.UndoBulk(ctx, 987654); !errors.Is(err, ErrNotFound) {
			t.Errorf("unknown action: %v", err)
		}
		if _, _, err := s.UndoBulk(ctx, second); err != nil {
			t.Error(err)
		}
		if _, _, err := s.UndoBulk(ctx, second); !errors.Is(err, ErrNotFound) {
			t.Errorf("undoing twice: %v", err)
		}
	})
}

// createUntil makes links to evil.example until it's told to stop.
func createUntil(t *testing.T, s *Links, stop *atomic.Bool, refused error) (wait func()) {
	t.Helper()
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			ctx := context.Background()
			for !stop.Load() {
				id, err := s.NextID(ctx)
				if err != nil {
					t.Error(err)
					return
				}
				in := testLink(id, fmt.Sprintf("r%06d", id))
				in.TargetHost, in.Domains = "evil.example", []string{"evil.example", "example"}
				if _, err := s.Insert(ctx, in, roomy); err != nil && !errors.Is(err, refused) {
					t.Error(err)
					return
				}
			}
		})
	}
	return wg.Wait
}

func TestNothingIsCreatedAfterAStop(t *testing.T) {
	db := newAdminDB(t)
	ctx := context.Background()

	t.Run("domain block", func(t *testing.T) {
		var stop atomic.Bool
		wait := createUntil(t, db.links, &stop, ErrBlocked)
		time.Sleep(100 * time.Millisecond)
		_, codes, err := db.links.BulkDisable(ctx, BulkTarget{Domain: "evil.example"}, "phishing")
		time.Sleep(100 * time.Millisecond)
		stop.Store(true)
		wait()
		if err != nil || len(codes) == 0 {
			t.Fatalf("disabled %d, %v", len(codes), err)
		}
		if n := db.count(t, "SELECT count(*) FROM links WHERE status = 'active'"); n != 0 {
			t.Errorf("%d links got past the block", n)
		}
	})

	t.Run("pause", func(t *testing.T) {
		db.clear(t)
		var stop atomic.Bool
		wait := createUntil(t, db.links, &stop, ErrPaused)
		time.Sleep(100 * time.Millisecond)
		on := true
		err := NewAdminSettings(db.links.pool).Change(ctx, SwitchChange{CreationPaused: &on})
		before := db.count(t, "SELECT count(*) FROM links")
		time.Sleep(100 * time.Millisecond)
		stop.Store(true)
		wait()
		if err != nil || before == 0 {
			t.Fatalf("%d links before the pause, %v", before, err)
		}
		if after := db.count(t, "SELECT count(*) FROM links"); after != before {
			t.Errorf("%d links created after the pause was confirmed", after-before)
		}
	})
}

func TestCreationPause(t *testing.T) {
	db := newAdminDB(t)
	ctx := context.Background()
	set := NewAdminSettings(db.links.pool)
	on, off := true, false
	create := func(code string) error {
		id, err := db.links.NextID(ctx)
		if err != nil {
			t.Fatal(err)
		}
		_, err = db.links.Insert(ctx, testLink(id, code), roomy)
		return err
	}

	if paused, err := set.CreationPaused(ctx); err != nil || paused {
		t.Errorf("before it's ever set: %v, %v", paused, err)
	}
	if err := set.Change(ctx, SwitchChange{CreationPaused: &on, InviteMode: &on}); err != nil {
		t.Fatal(err)
	}
	db.audited(t, "creation_paused", "", `{"on": true}`)
	db.audited(t, "invite_mode", "", `{"on": true}`)
	if err := create("pau0001"); !errors.Is(err, ErrPaused) {
		t.Errorf("while paused: %v", err)
	}
	if n := counter(t, db.links, roomy.Day, CounterLinksCreated); n != 0 {
		t.Errorf("a refused create used %d of the daily cap", n)
	}
	if err := set.Change(ctx, SwitchChange{CreationPaused: &off}); err != nil {
		t.Fatal(err)
	}
	if err := create("pau0002"); err != nil {
		t.Errorf("after the pause: %v", err)
	}
	if mode, err := set.InviteMode(ctx); err != nil || mode == nil || !*mode {
		t.Errorf("invite mode changed too: %v, %v", mode, err)
	}
	// Anything unexpected in the setting counts as paused.
	mustExec(t, db.owner, "UPDATE settings SET value = '\"no\"' WHERE key = 'creation_paused'")
	if err := create("pau0003"); !errors.Is(err, ErrPaused) {
		t.Errorf("with a value that makes no sense: %v", err)
	}
}

func TestSearchAndTotals(t *testing.T) {
	db := newAdminDB(t)
	ctx := context.Background()
	s := db.links
	i, err := NewAdminInvites(s.pool).Create(ctx, NewInvite{CodeHash: hashOf(3), MaxUses: 5, ExpiresIn: time.Hour})
	if err != nil {
		t.Fatal(err)
	}
	db.makeLink(t, "sea0001", "one.example", 7, i.ID)
	db.makeLink(t, "sea0002", "sub.one.example", 0, 0)
	db.makeLink(t, "sea0003", "100%.example", 0, 0)
	if _, _, err := s.BulkDisable(ctx, BulkTarget{Domain: "sub.one.example"}, "spam"); err != nil {
		t.Fatal(err)
	}

	for name, tt := range map[string]struct {
		f    LinkFilter
		want string
	}{
		"everything, newest first":  {LinkFilter{}, "sea0003 sea0002 sea0001"},
		"code":                      {LinkFilter{Text: "sea0001"}, "sea0001"},
		"part of a code":            {LinkFilter{Text: "zzz0001"}, ""},
		"destination, any case":     {LinkFilter{Text: "SUB.one"}, "sea0002"},
		"wildcards are plain text":  {LinkFilter{Text: "%"}, "sea0003"},
		"quotes are plain text":     {LinkFilter{Text: "' OR 1=1 --"}, ""},
		"status":                    {LinkFilter{Status: StatusDisabled}, "sea0002"},
		"domain":                    {LinkFilter{Domain: "one.example"}, "sea0002 sea0001"},
		"invite":                    {LinkFilter{InviteID: i.ID}, "sea0001"},
		"filters are used together": {LinkFilter{Domain: "one.example", Status: StatusActive}, "sea0001"},
	} {
		links, more, err := s.Search(ctx, tt.f, 1, 10)
		if err != nil || more {
			t.Fatalf("%s: %v %v", name, more, err)
		}
		var got []string
		for _, l := range links {
			got = append(got, l.Code)
		}
		if strings.Join(got, " ") != tt.want {
			t.Errorf("%s = %v, want %s", name, got, tt.want)
		}
	}

	links, more, err := s.Search(ctx, LinkFilter{}, 2, 1)
	if err != nil || !more || len(links) != 1 || links[0].Code != "sea0002" {
		t.Fatalf("page 2 = %+v, %v, %v", links, more, err)
	}
	if l := links[0]; l.DisabledAt == nil || l.DisabledReason == nil || *l.DisabledReason != "spam" || l.BulkActionID == nil || l.CreatorKnown {
		t.Errorf("disabled link = %+v", l)
	}

	mustExec(t, db.owner, "INSERT INTO click_daily (link_id, day, clicks) SELECT id, '2026-12-19', 4 FROM links")
	mustExec(t, db.owner, "INSERT INTO daily_counters (day, name, value) VALUES ('2026-12-19', 'new_referrers', 6)")
	got, err := s.Totals(ctx, roomy.Day)
	if want := (Totals{Links: 3, Disabled: 1, ClicksToday: 12, CreatedToday: 3, ReferrersToday: 6}); err != nil || got != want {
		t.Errorf("totals = %+v, %v; want %+v", got, err, want)
	}
	if got, err := s.Totals(ctx, roomy.Day.AddDate(0, 0, 1)); err != nil || got != (Totals{Links: 3, Disabled: 1}) {
		t.Errorf("the next day = %+v, %v", got, err)
	}
}

func TestStoppedLinksCleanup(t *testing.T) {
	db := newAdminDB(t)
	ctx := context.Background()
	s := db.links
	now := time.Now()
	cutoff := now.AddDate(0, 0, -90)
	disable := func(code, age, hold string) {
		db.makeLink(t, code, "a.example", 0, 0)
		if err := s.Disable(ctx, code, "x"); err != nil {
			t.Fatal(err)
		}
		mustExec(t, db.owner, "UPDATE links SET expires_at = now() - interval '300 days', disabled_at = now() - interval '"+age+"' WHERE code = '"+code+"'")
		if hold != "" {
			mustExec(t, db.owner, "UPDATE links SET hold_until = now() + interval '"+hold+"', hold_reason = 'x' WHERE code = '"+code+"'")
		}
	}
	disable("old0001", "91 days", "")
	disable("old0002", "91 days", "")
	disable("old0003", "120 days", "-1 day")
	disable("new0001", "89 days", "")
	disable("hld0001", "120 days", "1 day")
	disable("day0001", "1 hour", "")

	t.Run("expiry doesn't erase a disabled link early", func(t *testing.T) {
		if n, err := s.DeleteExpired(ctx, now, 10); err != nil || n != 0 {
			t.Errorf("deleted %d, %v", n, err)
		}
	})
	t.Run("erased at 90 days unless on hold", func(t *testing.T) {
		if n, err := s.DeleteOldDisabled(ctx, cutoff, now, 1); err != nil || n != 3 {
			t.Errorf("erased %d, %v; want 3", n, err)
		}
		if db.count(t, "SELECT count(*) FROM links WHERE code IN ('new0001', 'hld0001', 'day0001')") != 3 {
			t.Error("erased one that should be kept")
		}
		if db.count(t, "SELECT count(*) FROM deleted_links") != 0 {
			t.Error("erasing started another 90 days")
		}
	})

	mustExec(t, db.owner, `INSERT INTO deleted_links (code, target_url, created_at, deleted_at, deleted_by) VALUES
		('rec0001', 'x', now(), now() - interval '91 days', 'creator'), ('rec0002', 'x', now(), now() - interval '89 days', 'admin'),
		('rec0003', 'x', now(), now() - interval '23 hours', 'admin'), ('rec0004', 'x', now(), now() - interval '25 hours', 'admin')`)
	t.Run("only links stopped lately are cleared at startup", func(t *testing.T) {
		codes, err := s.RecentlyStopped(ctx, 24*time.Hour)
		slices.Sort(codes)
		if err != nil || !slices.Equal(codes, []string{"day0001", "rec0003"}) {
			t.Errorf("got %v, %v", codes, err)
		}
	})
	t.Run("records are erased at 90 days", func(t *testing.T) {
		if n, err := s.EraseOldDeleted(ctx, cutoff, 10); err != nil || n != 1 {
			t.Errorf("erased %d, %v; want 1", n, err)
		}
	})
}

func TestBlockedDomainRecords(t *testing.T) {
	db := newAdminDB(t)
	ctx := context.Background()
	s := db.links
	block := func(reason string) int {
		t.Helper()
		if _, _, err := s.BulkDisable(ctx, BulkTarget{Domain: "evil.example"}, reason); err != nil {
			t.Fatal(err)
		}
		return db.count(t, "SELECT id FROM blocked_domains")
	}

	first := block("phishing")
	if again := block("malware"); again != first {
		t.Errorf("blocking twice changed the id from %d to %d", first, again)
	}
	if db.count(t, "SELECT count(*) FROM blocked_domains WHERE reason = 'phishing'") != 1 {
		t.Error("blocking twice changed the first reason")
	}
	if n := db.count(t, "SELECT count(*) FROM audit_log WHERE action = 'bulk_disable' AND target = $1", fmt.Sprint(first)); n != 2 {
		t.Errorf("%d entries for the block, want 2", n)
	}

	// Blocked, unblocked, blocked and unblocked again: two records.
	if err := s.UnblockDomain(ctx, "evil.example"); err != nil {
		t.Fatal(err)
	}
	second := block("back again")
	if second == first {
		t.Error("a new block reused the old id")
	}
	if err := s.UnblockDomain(ctx, "evil.example"); err != nil {
		t.Fatal(err)
	}
	if n := db.count(t, "SELECT count(*) FROM unblocked_domains"); n != 2 {
		t.Fatalf("%d records, want 2", n)
	}

	if err := s.EraseUnblocked(ctx, int64(first)); err != nil {
		t.Fatal(err)
	}
	if err := s.EraseUnblocked(ctx, int64(first)); !errors.Is(err, ErrNotFound) {
		t.Errorf("erasing twice: %v", err)
	}
	db.audited(t, "unblocked_domain_erase", fmt.Sprint(first), `{}`)

	mustExec(t, db.owner, "UPDATE unblocked_domains SET unblocked_at = now() - interval '91 days'")
	mustExec(t, db.owner, "INSERT INTO unblocked_domains (id, domain, added_at, unblocked_at) VALUES (9999, 'new.example', now(), now() - interval '89 days')")
	if n, err := s.EraseOldUnblocked(ctx, time.Now().AddDate(0, 0, -90), 10); err != nil || n != 1 {
		t.Errorf("erased %d, %v; want 1", n, err)
	}
	if db.count(t, "SELECT count(*) FROM unblocked_domains WHERE domain = 'new.example'") != 1 {
		t.Error("erased a record that isn't 90 days old")
	}

	// No record, no unblock.
	block("spam")
	mustExec(t, db.owner, "REVOKE INSERT (id, domain, reason, added_at) ON unblocked_domains FROM shortlink_app")
	if s.UnblockDomain(ctx, "evil.example") == nil || db.count(t, "SELECT count(*) FROM blocked_domains") != 1 {
		t.Error("unblocked without a record")
	}
}

func TestMigrationKeepsDisabledLinks(t *testing.T) {
	db := newAdminDB(t)
	ctx := context.Background()
	url := db.cli.pool.Config().ConnString()
	db.makeLink(t, "mig0001", "a.example", 0, 0)
	if err := db.links.Disable(ctx, "mig0001", "spam"); err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	for _, direction := range []string{"down", "down", "up"} {
		if err := Migrate(ctx, url, direction, &out); err != nil {
			t.Fatalf("%s: %v", direction, err)
		}
	}
	if db.count(t, "SELECT count(*) FROM links WHERE code = 'mig0001' AND status = 'disabled' AND disabled_at IS NOT NULL") != 1 {
		t.Error("a link disabled before the migration has no date")
	}
}

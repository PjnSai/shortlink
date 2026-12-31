package store

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PjnSai/shortlink/internal/auth"
	"github.com/PjnSai/shortlink/internal/config"
)

func adminLimits() config.AdminLimits {
	return config.AdminLimits{
		SessionIdle:  30 * time.Minute,
		SessionMax:   8 * time.Hour,
		SessionTouch: time.Minute,
		WaitSteps: []config.WaitStep{
			{Wrong: 5, Wait: 15 * time.Minute}, {Wrong: 3, Wait: 30 * time.Minute}, {Wrong: 1, Wait: 24 * time.Hour},
		},
		BlockAfter:        50,
		BlockFor:          720 * time.Hour,
		CloseAfterCodes:   50,
		VisitorRetention:  168 * time.Hour,
		MaxVisitors:       10000,
		WaitEntriesPerDay: 200,
		AuditPageSize:     100,
	}
}

// adminDB has the store as the server sees it (app role), as the admin
// commands see it (owner role), and a plain owner connection.
type adminDB struct {
	app, cli *Admin
	links    *Links
	owner    *pgx.Conn
	appConn  *pgx.Conn
	step     int64
}

var adminNow = time.Date(2026, 12, 23, 9, 0, 0, 0, time.UTC)

func newAdminDB(t *testing.T) *adminDB {
	t.Helper()
	links, migratorURL := newLinkStore(t)
	pool, err := pgxpool.New(context.Background(), migratorURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return &adminDB{
		app:     NewAdmin(links.pool, adminLimits()),
		cli:     NewAdmin(pool, adminLimits()),
		links:   links,
		owner:   connect(t, migratorURL),
		appConn: connect(t, links.pool.Config().ConnString()),
	}
}

var testAccount = AdminAccount{Username: "owner", PasswordHash: "hash one", SealedSecret: []byte("sealed one")}

// fresh starts again with an account nobody has tried to log in to.
func (db *adminDB) fresh(t *testing.T) {
	t.Helper()
	for _, table := range []string{"admin_users", "login_waits", "audit_log", "daily_counters"} {
		mustExec(t, db.owner, "DELETE FROM "+table)
	}
	db.app.limits, db.cli.limits = adminLimits(), adminLimits()
	db.step = 100
	if err := db.cli.Create(context.Background(), testAccount, db.step); err != nil {
		t.Fatal(err)
	}
	mustExec(t, db.owner, "DELETE FROM audit_log")
}

const (
	right         = "right"
	wrongPassword = "wrong password"
	wrongCode     = "wrong code"
)

// try logs in as visitor number n. A right one uses the next code.
func (db *adminDB) try(t *testing.T, n int, what string, now time.Time) LoginResult {
	t.Helper()
	in := LoginTry{Checked: testAccount, Visitor: visitorHash(n), PasswordOK: what != wrongPassword, Now: now}
	in.SessionHash = []byte(fmt.Sprintf("%032d", now.UnixNano()%1e18))
	if what != wrongCode {
		db.step++
		in.CodeStep = db.step
	}
	got, err := db.app.FinishLogin(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func visitorHash(n int) []byte { return []byte(fmt.Sprintf("visitor %024d", n)) }

func (db *adminDB) count(t *testing.T, query string, args ...any) (n int) {
	t.Helper()
	if err := db.owner.QueryRow(context.Background(), query, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func (db *adminDB) entries(t *testing.T, action string) int {
	t.Helper()
	return db.count(t, "SELECT count(*) FROM audit_log WHERE action = $1", action)
}

func (db *adminDB) waitLeft(t *testing.T, visitor int, now time.Time) time.Duration {
	t.Helper()
	next, err := db.app.MayTryAt(context.Background(), visitorHash(visitor), now)
	if err != nil {
		t.Fatal(err)
	}
	return next.Sub(now)
}

func TestAppRoleCannotTouchWhatItShouldNot(t *testing.T) {
	db := newAdminDB(t)
	db.fresh(t)
	ctx := context.Background()
	link := insertWithToken(t, db.links, "tgt0001", hashOf(1))
	if db.try(t, 1, right, adminNow) != LoginOK {
		t.Fatal("couldn't log in")
	}

	for _, sql := range []string{
		// Where a link points, and anything else that says which link it is.
		"UPDATE links SET target_url = 'https://evil.example/'",
		"UPDATE links SET target_host = 'evil.example'",
		"UPDATE links SET code = 'evil001'",
		"UPDATE links SET id = 9",
		"UPDATE links SET created_at = now()",
		"UPDATE links SET expires_at = NULL",
		"UPDATE links SET status = 'active', target_url = 'https://evil.example/'",
		// The record of a deleted link.
		"UPDATE deleted_links SET target_url = 'https://nothing.example/'",
		"INSERT INTO deleted_links (code, target_url, created_at, deleted_at, deleted_by) VALUES ('old0001', 'x', now(), '2020-01-01', 'admin')",
		"UPDATE used_idempotency_keys SET made_at = now()",
		"UPDATE unblocked_domains SET domain = 'nothing.example'",
		"INSERT INTO unblocked_domains (id, domain, added_at, unblocked_at) VALUES (99, 'x', now(), '2020-01-01')",
		// The account.
		"UPDATE admin_users SET password_hash = 'mine'",
		"UPDATE admin_users SET totp_secret_enc = 'mine'",
		"UPDATE admin_users SET username = 'mine'",
		"INSERT INTO admin_users (username, password_hash, totp_secret_enc, totp_last_step) VALUES ('mine', 'x', 'x', 0)",
		"DELETE FROM admin_users",
		// Making a session last longer, or be someone else's.
		"UPDATE admin_sessions SET expires_at = now() + interval '1 year'",
		"UPDATE admin_sessions SET token_hash = token_hash",
		// History.
		"UPDATE audit_log SET action = 'nothing'",
		"DELETE FROM audit_log",
		"TRUNCATE audit_log",
		"INSERT INTO audit_log (at, kind, actor, action) VALUES ('2020-01-01', 'routine', 'admin', 'backdated')",
		// The schema.
		"CREATE TABLE sneaky (id int)",
		"ALTER TABLE audit_log ADD COLUMN x int",
	} {
		wantDenied(t, db.appConn, sql)
	}
	for _, sql := range []string{
		"DROP FUNCTION erase_old_audit(integer)",
		"CREATE OR REPLACE FUNCTION erase_old_audit(batch integer) RETURNS bigint LANGUAGE sql AS 'SELECT 0::bigint'",
	} {
		if _, err := db.appConn.Exec(ctx, sql); err == nil {
			t.Errorf("%q was allowed", sql)
		}
	}
	if got, err := db.links.ByCode(ctx, "tgt0001"); err != nil || got.TargetURL != link.TargetURL {
		t.Errorf("link is now %+v, %v", got, err)
	}

	// What the code does change still works.
	if err := db.links.Disable(ctx, "tgt0001", "spam"); err != nil {
		t.Error(err)
	}
	if err := db.links.RotateToken(ctx, "tgt0001", hashOf(1), hashOf(2)); err != nil {
		t.Error(err)
	}
	if _, err := db.links.ClearCreatorHashes(ctx, time.Now()); err != nil {
		t.Error(err)
	}
}

func TestLoginAndSessions(t *testing.T) {
	db := newAdminDB(t)
	ctx := context.Background()
	login := func(t *testing.T, session byte, now time.Time) {
		t.Helper()
		db.step++
		got, err := db.app.FinishLogin(ctx, LoginTry{Checked: testAccount, Visitor: visitorHash(1), PasswordOK: true, CodeStep: db.step, SessionHash: hashOf(session), Now: now})
		if err != nil || got != LoginOK {
			t.Fatalf("login: %s, %v", got, err)
		}
	}
	valid := func(t *testing.T, session byte, now time.Time) bool {
		t.Helper()
		_, err := db.app.Session(ctx, hashOf(session), now)
		if err != nil && !errors.Is(err, ErrNoSession) {
			t.Fatal(err)
		}
		return err == nil
	}

	t.Run("shows the last login and the tries before this one", func(t *testing.T) {
		db.fresh(t)
		login(t, 1, adminNow)
		s, err := db.app.Session(ctx, hashOf(1), adminNow)
		if err != nil || s.Username != "owner" || s.PreviousLogin != nil || s.FailedBefore != 0 || !s.ExpiresAt.Equal(adminNow.Add(8*time.Hour)) {
			t.Fatalf("first session = %+v, %v", s, err)
		}
		later := adminNow.Add(time.Hour)
		db.try(t, 2, wrongPassword, later)
		db.try(t, 3, wrongCode, later)
		login(t, 2, later)
		s, err = db.app.Session(ctx, hashOf(2), later)
		if err != nil || s.PreviousLogin == nil || !s.PreviousLogin.Equal(adminNow) || s.FailedBefore != 2 {
			t.Errorf("second session = %+v, %v; want the first login and 2 failed tries", s, err)
		}
	})

	t.Run("a new login ends the old session", func(t *testing.T) {
		db.fresh(t)
		login(t, 1, adminNow)
		login(t, 2, adminNow.Add(time.Minute))
		if valid(t, 1, adminNow.Add(time.Minute)) || !valid(t, 2, adminNow.Add(time.Minute)) {
			t.Error("want only the newest session to work")
		}
	})

	t.Run("ends after 30 minutes idle", func(t *testing.T) {
		db.fresh(t)
		login(t, 1, adminNow)
		if !valid(t, 1, adminNow.Add(29*time.Minute)) {
			t.Fatal("ended too soon")
		}
		// That request started the 30 minutes again.
		if !valid(t, 1, adminNow.Add(58*time.Minute)) {
			t.Fatal("using the session didn't keep it going")
		}
		if valid(t, 1, adminNow.Add(88*time.Minute)) {
			t.Error("still works after 30 idle minutes")
		}
	})

	t.Run("ends after 8 hours however busy", func(t *testing.T) {
		db.fresh(t)
		login(t, 1, adminNow)
		for at := 20 * time.Minute; at < 8*time.Hour; at += 20 * time.Minute {
			if !valid(t, 1, adminNow.Add(at)) {
				t.Fatalf("ended after %v", at)
			}
		}
		if valid(t, 1, adminNow.Add(8*time.Hour)) {
			t.Error("still works after 8 hours")
		}
	})

	t.Run("last use is saved at most once a minute", func(t *testing.T) {
		db.fresh(t)
		login(t, 1, adminNow)
		seen := func() (at time.Time) {
			if err := db.owner.QueryRow(ctx, "SELECT last_seen_at FROM admin_sessions").Scan(&at); err != nil {
				t.Fatal(err)
			}
			return at
		}
		valid(t, 1, adminNow.Add(59*time.Second))
		if !seen().Equal(adminNow) {
			t.Error("written again within a minute")
		}
		valid(t, 1, adminNow.Add(60*time.Second))
		if !seen().Equal(adminNow.Add(time.Minute)) {
			t.Error("not written after a minute")
		}
	})

	t.Run("logging out ends it", func(t *testing.T) {
		db.fresh(t)
		login(t, 1, adminNow)
		if err := db.app.EndSession(ctx, hashOf(9)); err != nil || !valid(t, 1, adminNow) || db.entries(t, "logout") != 0 {
			t.Fatalf("another token's logout: %v", err)
		}
		if err := db.app.EndSession(ctx, hashOf(1)); err != nil || valid(t, 1, adminNow) || db.entries(t, "logout") != 1 {
			t.Errorf("after logging out: %v", err)
		}
	})

	t.Run("a session added straight to the database doesn't work", func(t *testing.T) {
		db.fresh(t)
		keys, err := auth.NewKeys(bytes.Repeat([]byte{7}, 32))
		if err != nil {
			t.Fatal(err)
		}
		token, _, err := keys.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		// The attacker knows the token and can write as the app, but can
		// only guess at how it's hashed.
		if _, err := db.appConn.Exec(ctx, `INSERT INTO admin_sessions (token_hash, admin_id, created_at, last_seen_at, expires_at, failed_before)
			VALUES (sha256($1::text::bytea), 1, $2, $2, $3, 0)`, token, adminNow, adminNow.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		hash, _ := keys.SessionHash(token)
		if _, err := db.app.Session(ctx, hash, adminNow); !errors.Is(err, ErrNoSession) {
			t.Errorf("error = %v, want ErrNoSession", err)
		}
	})
}

func TestCodesWorkOnce(t *testing.T) {
	db := newAdminDB(t)
	ctx := context.Background()
	use := func(step int64) LoginResult {
		got, err := db.app.FinishLogin(ctx, LoginTry{Checked: testAccount, Visitor: visitorHash(1), PasswordOK: true, CodeStep: step, SessionHash: hashOf(byte(step)), Now: adminNow})
		if err != nil {
			t.Fatal(err)
		}
		return got
	}

	db.fresh(t)
	if got := use(100); got != LoginWrongCode {
		t.Errorf("the code used at setup: %s", got)
	}
	if got := use(101); got != LoginOK {
		t.Errorf("a new code: %s", got)
	}
	if got := use(101); got != LoginWrongCode {
		t.Errorf("the same code again: %s", got)
	}
	if got := use(99); got != LoginWrongCode {
		t.Errorf("an older code: %s", got)
	}

	// Two requests with one code at the same moment.
	db.fresh(t)
	results := make(chan LoginResult, 10)
	var wg sync.WaitGroup
	for n := range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			got, err := db.app.FinishLogin(ctx, LoginTry{Checked: testAccount, Visitor: visitorHash(n), PasswordOK: true, CodeStep: 101, SessionHash: hashOf(byte(n)), Now: adminNow})
			if err != nil {
				t.Error(err)
			}
			results <- got
		}()
	}
	wg.Wait()
	close(results)
	won := 0
	for got := range results {
		if got == LoginOK {
			won++
		}
	}
	if won != 1 || db.count(t, "SELECT count(*) FROM admin_sessions") != 1 {
		t.Errorf("one code logged in %d times", won)
	}
}

func TestVisitorWaits(t *testing.T) {
	db := newAdminDB(t)

	t.Run("steps, and a login clears them", func(t *testing.T) {
		db.fresh(t)
		now := adminNow
		for _, step := range []struct {
			tries int
			wait  time.Duration
		}{{5, 15 * time.Minute}, {3, 30 * time.Minute}, {1, 24 * time.Hour}} {
			for i := range step.tries {
				if left := db.waitLeft(t, 1, now); left != 0 {
					t.Fatalf("waiting %v before try %d", left, i+1)
				}
				if got := db.try(t, 1, wrongPassword, now); got != LoginWrongPassword {
					t.Fatalf("got %s", got)
				}
			}
			if left := db.waitLeft(t, 1, now); left != step.wait {
				t.Fatalf("waiting %v, want %v", left, step.wait)
			}
			// Even the right details are refused, and don't count.
			if got := db.try(t, 1, right, now.Add(step.wait-time.Second)); got != LoginVisitorWaiting {
				t.Fatalf("a right try during the wait: %s", got)
			}
			now = now.Add(step.wait)
		}
		if got := db.try(t, 1, right, now); got != LoginOK {
			t.Fatalf("after the wait: %s", got)
		}
		if n := db.count(t, "SELECT count(*) FROM login_waits"); n != 0 {
			t.Errorf("%d waits left after logging in", n)
		}
		if db.entries(t, "visitor_wait") != 3 {
			t.Errorf("%d waits in the audit log, want 3", db.entries(t, "visitor_wait"))
		}
	})

	t.Run("someone else isn't held up", func(t *testing.T) {
		db.fresh(t)
		for range 5 {
			db.try(t, 1, wrongPassword, adminNow)
		}
		if got := db.try(t, 2, right, adminNow); got != LoginOK {
			t.Errorf("another visitor: %s", got)
		}
	})

	t.Run("wrong codes count too, so waits don't show the password was right", func(t *testing.T) {
		db.fresh(t)
		for range 5 {
			db.try(t, 1, wrongCode, adminNow)
		}
		if left := db.waitLeft(t, 1, adminNow); left != 15*time.Minute {
			t.Errorf("waiting %v after 5 wrong codes, want the same 15m as for passwords", left)
		}
	})

	t.Run("blocked at 50, for 30 days", func(t *testing.T) {
		db.fresh(t)
		mustExec(t, db.owner, "INSERT INTO login_waits (visitor_hash, fails, last_failed_at) VALUES ('"+string(visitorHash(1))+"', 49, '2026-12-22 09:00Z')")
		db.try(t, 1, wrongPassword, adminNow)
		if left := db.waitLeft(t, 1, adminNow); left != 720*time.Hour {
			t.Errorf("blocked for %v, want 30 days", left)
		}
		if got := db.try(t, 1, right, adminNow.Add(719*time.Hour)); got != LoginVisitorWaiting {
			t.Errorf("a right try while blocked: %s", got)
		}
		if db.entries(t, "visitor_blocked") != 1 {
			t.Error("the block isn't in the audit log")
		}
		if got := db.try(t, 1, right, adminNow.Add(720*time.Hour)); got != LoginOK {
			t.Errorf("after the block: %s", got)
		}
	})

	t.Run("sending many at once doesn't get more tries", func(t *testing.T) {
		db.fresh(t)
		// All 30 passed the first check before any was counted. The last to
		// be decided has the right details.
		counts := map[LoginResult]int{}
		var mu sync.Mutex
		var wg sync.WaitGroup
		for range 30 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				got, err := db.app.FinishLogin(context.Background(), LoginTry{Checked: testAccount, Visitor: visitorHash(1), SessionHash: hashOf(1), Now: adminNow})
				if err != nil {
					t.Error(err)
				}
				mu.Lock()
				counts[got]++
				mu.Unlock()
			}()
		}
		wg.Wait()
		if counts[LoginWrongPassword] != 5 || counts[LoginVisitorWaiting] != 25 {
			t.Errorf("results %v, want 5 counted and 25 refused", counts)
		}
		if got := db.try(t, 1, right, adminNow); got != LoginVisitorWaiting {
			t.Errorf("a right guess among them: %s", got)
		}
	})

	t.Run("the table stays bounded, and blocks go last", func(t *testing.T) {
		db.fresh(t)
		db.app.limits.MaxVisitors = 3
		mustExec(t, db.owner, "INSERT INTO login_waits (visitor_hash, fails, last_failed_at, wait_until, blocked) VALUES ('"+string(visitorHash(0))+"', 50, '2026-12-01', '2026-12-31', true)")
		for n := 1; n <= 4; n++ {
			db.try(t, n, wrongPassword, adminNow.Add(time.Duration(n)*time.Second))
		}
		for n, want := range []int{1, 0, 0, 1, 1} {
			if got := db.count(t, "SELECT count(*) FROM login_waits WHERE visitor_hash = $1", visitorHash(n)); got != want {
				t.Errorf("visitor %d: %d rows, want %d", n, got, want)
			}
		}
	})
}

func TestOthersTriesNeverHoldUpTheOwner(t *testing.T) {
	db := newAdminDB(t)

	t.Run("wrong passwords from many addresses", func(t *testing.T) {
		db.fresh(t)
		for n := range 200 {
			if got := db.try(t, 1000+n, wrongPassword, adminNow); got != LoginWrongPassword {
				t.Fatalf("attacker %d: %s", n, got)
			}
		}
		// The owner still gets the usual five tries, then the usual wait.
		for i := range 5 {
			if got := db.try(t, 1, wrongPassword, adminNow); got != LoginWrongPassword {
				t.Fatalf("the owner's try %d: %s", i+1, got)
			}
		}
		if left := db.waitLeft(t, 1, adminNow); left != 15*time.Minute {
			t.Errorf("the owner waits %v, want 15m", left)
		}
		if got := db.try(t, 1, right, adminNow.Add(15*time.Minute)); got != LoginOK {
			t.Errorf("the owner: %s", got)
		}
	})

	t.Run("wrong codes from other addresses", func(t *testing.T) {
		db.fresh(t)
		for n := range 49 {
			if got := db.try(t, 1000+n, wrongCode, adminNow); got != LoginWrongCode {
				t.Fatalf("attacker %d: %s", n, got)
			}
		}
		if got := db.try(t, 1, right, adminNow); got != LoginOK {
			t.Errorf("the owner: %s", got)
		}
		if n := db.count(t, "SELECT code_fails FROM admin_users"); n != 0 {
			t.Errorf("%d wrong codes still counted after a login", n)
		}
	})
}

func TestWrongCodesCloseLogin(t *testing.T) {
	db := newAdminDB(t)
	ctx := context.Background()

	t.Run("wrong passwords can't cause it", func(t *testing.T) {
		db.fresh(t)
		for n := range 60 {
			db.try(t, n, wrongPassword, adminNow)
		}
		if n := db.count(t, "SELECT code_fails FROM admin_users"); n != 0 {
			t.Errorf("%d wrong codes counted", n)
		}
	})

	t.Run("50 close login until 2FA is reset", func(t *testing.T) {
		db.fresh(t)
		// Five from each address, the most each gets before it has to wait.
		for n := range 50 {
			if got := db.try(t, n/5, wrongCode, adminNow); got != LoginWrongCode {
				t.Fatalf("wrong code %d: %s", n+1, got)
			}
		}
		if db.entries(t, "login_closed") != 1 {
			t.Error("the closing isn't in the audit log")
		}
		years := adminNow.AddDate(3, 0, 0)
		if got := db.try(t, 99, right, years); got != LoginClosed {
			t.Fatalf("years later: %s", got)
		}
		if err := db.cli.ResetPassword(ctx, testAccount.PasswordHash); err != nil {
			t.Fatal(err)
		}
		if got := db.try(t, 99, right, years); got != LoginClosed {
			t.Fatalf("after a password reset: %s", got)
		}
		if err := db.cli.ResetTOTP(ctx, testAccount.SealedSecret, db.step); err != nil {
			t.Fatal(err)
		}
		if got := db.try(t, 99, right, years); got != LoginOK {
			t.Errorf("after a 2FA reset: %s", got)
		}
	})
}

func TestAdminCommands(t *testing.T) {
	db := newAdminDB(t)
	ctx := context.Background()

	t.Run("no account yet", func(t *testing.T) {
		if _, err := db.app.Account(ctx); !errors.Is(err, ErrNoAdmin) {
			t.Errorf("Account: %v", err)
		}
		if err := db.cli.ResetPassword(ctx, "x"); !errors.Is(err, ErrNoAdmin) {
			t.Errorf("ResetPassword: %v", err)
		}
		if err := db.cli.ResetTOTP(ctx, []byte("x"), 1); !errors.Is(err, ErrNoAdmin) {
			t.Errorf("ResetTOTP: %v", err)
		}
		if next, err := db.app.MayTryAt(ctx, visitorHash(1), adminNow); err != nil || !next.Equal(adminNow) {
			t.Errorf("MayTryAt: %v, %v", next, err)
		}
	})

	t.Run("only one account", func(t *testing.T) {
		db.fresh(t)
		second := AdminAccount{Username: "second", PasswordHash: "x", SealedSecret: []byte("x")}
		if err := db.cli.Create(ctx, second, 1); !errors.Is(err, ErrAdminExists) {
			t.Errorf("error = %v, want ErrAdminExists", err)
		}
		if a, err := db.app.Account(ctx); err != nil || a.Username != "owner" {
			t.Errorf("account = %+v, %v", a, err)
		}
	})

	t.Run("resets end the session and clear waits", func(t *testing.T) {
		for name, reset := range map[string]func() error{
			"reset_password": func() error { return db.cli.ResetPassword(ctx, "hash two") },
			"reset_2fa":      func() error { return db.cli.ResetTOTP(ctx, []byte("sealed two"), 500) },
		} {
			db.fresh(t)
			db.try(t, 1, right, adminNow)
			for range 5 {
				db.try(t, 2, wrongPassword, adminNow)
			}
			if err := reset(); err != nil {
				t.Fatal(err)
			}
			if db.count(t, "SELECT count(*) FROM admin_sessions") != 0 || db.waitLeft(t, 2, adminNow) != 0 {
				t.Errorf("%s: the session or the wait is still there", name)
			}
			if db.count(t, "SELECT count(*) FROM audit_log WHERE action = $1 AND actor = 'cli' AND kind = 'important'", name) != 1 {
				t.Errorf("%s isn't in the audit log", name)
			}
			// A login that was being checked against the old details.
			if got := db.try(t, 1, right, adminNow); got != LoginChanged {
				t.Errorf("%s: a login begun before it: %s", name, got)
			}
		}
	})
}

func TestAuditLog(t *testing.T) {
	db := newAdminDB(t)
	ctx := context.Background()
	invites, settings := NewInvites(db.links.pool), NewSettings(db.links.pool)

	t.Run("invite commands are recorded without the label", func(t *testing.T) {
		db.fresh(t)
		i, err := invites.Create(ctx, NewInvite{CodeHash: hashOf(1), Label: "for Sam", MaxUses: 1, ExpiresIn: time.Hour})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := invites.List(ctx); err != nil {
			t.Fatal(err)
		}
		if err := invites.Revoke(ctx, i.ID); err != nil {
			t.Fatal(err)
		}
		if err := invites.ClearLabel(ctx, i.ID); err != nil {
			t.Fatal(err)
		}
		if err := settings.SetInviteMode(ctx, true); err != nil {
			t.Fatal(err)
		}
		if err := invites.ClearLabel(ctx, 999999); !errors.Is(err, ErrInviteNotFound) {
			t.Errorf("unknown id: %v", err)
		}
		entries, more, err := db.app.AuditPage(ctx, 1)
		if err != nil || more {
			t.Fatal(more, err)
		}
		var got []string
		for _, e := range entries {
			if e.Kind != "important" || e.Actor != "cli" || e.At.IsZero() {
				t.Errorf("entry = %+v", e)
			}
			got = append(got, e.Action+" "+e.Target+" "+string(e.Details))
		}
		id := fmt.Sprint(i.ID)
		want := `invite_mode  {"on": true}|invite_clear_label ` + id + ` {}|invite_revoke ` + id + ` {}|invite_list  {}|invite_create ` + id + ` {}`
		if s := strings.Join(got, "|"); s != want {
			t.Errorf("entries = %s\nwant      %s", s, want)
		}
	})

	t.Run("no record, no action", func(t *testing.T) {
		db.fresh(t)
		i, err := invites.Create(ctx, NewInvite{CodeHash: hashOf(2), Label: "keep", MaxUses: 1, ExpiresIn: time.Hour})
		if err != nil {
			t.Fatal(err)
		}
		if err := settings.SetInviteMode(ctx, false); err != nil {
			t.Fatal(err)
		}
		mustExec(t, db.owner, "REVOKE INSERT (kind, actor, action, target, details) ON audit_log FROM shortlink_app")
		t.Cleanup(func() {
			mustExec(t, db.owner, "GRANT INSERT (kind, actor, action, target, details) ON audit_log TO shortlink_app")
		})
		_, loginErr := db.app.FinishLogin(ctx, LoginTry{Checked: testAccount, Visitor: visitorHash(1), PasswordOK: true, CodeStep: 101, SessionHash: hashOf(1), Now: adminNow})
		_, createErr := invites.Create(ctx, NewInvite{CodeHash: hashOf(3), MaxUses: 1, ExpiresIn: time.Hour})
		for name, err := range map[string]error{
			"login": loginErr, "create": createErr, "revoke": invites.Revoke(ctx, i.ID),
			"clear label": invites.ClearLabel(ctx, i.ID), "mode": settings.SetInviteMode(ctx, true),
		} {
			if err == nil {
				t.Errorf("%s worked without being recorded", name)
			}
		}
		on, err := settings.InviteMode(ctx)
		if err != nil || on == nil || *on ||
			db.count(t, "SELECT count(*) FROM admin_sessions") != 0 ||
			db.count(t, "SELECT count(*) FROM invite_codes WHERE code_hash = $1", hashOf(3)) != 0 ||
			db.count(t, "SELECT count(*) FROM invite_codes WHERE id = $1 AND label = 'keep' AND revoked_at IS NULL", i.ID) != 1 {
			t.Error("something was changed anyway")
		}
	})

	t.Run("only so many visitor waits are listed a day", func(t *testing.T) {
		db.fresh(t)
		db.app.limits.WaitEntriesPerDay = 2
		db.app.limits.WaitSteps = []config.WaitStep{{Wrong: 1, Wait: time.Minute}}
		for n := range 6 {
			db.try(t, n, wrongPassword, adminNow)
		}
		if db.entries(t, "visitor_wait") != 2 || db.entries(t, "more_waits_not_listed") != 1 {
			t.Errorf("%d waits and %d notes, want 2 and 1", db.entries(t, "visitor_wait"), db.entries(t, "more_waits_not_listed"))
		}
		db.try(t, 9, wrongPassword, adminNow.Add(24*time.Hour))
		if db.entries(t, "visitor_wait") != 3 {
			t.Error("the next day's waits aren't listed")
		}
	})

	t.Run("pages, newest first", func(t *testing.T) {
		db.fresh(t)
		db.app.limits.AuditPageSize = 2
		mustExec(t, db.owner, "INSERT INTO audit_log (kind, actor, action) SELECT 'routine', 'admin', 'entry_' || n FROM generate_series(1, 5) n")
		for page, want := range map[int]string{1: "entry_5 entry_4 true", 2: "entry_3 entry_2 true", 3: "entry_1 false", 4: "false"} {
			entries, more, err := db.app.AuditPage(ctx, page)
			if err != nil {
				t.Fatal(err)
			}
			got := ""
			for _, e := range entries {
				got += e.Action + " "
			}
			if got += fmt.Sprint(more); got != want {
				t.Errorf("page %d = %q, want %q", page, got, want)
			}
		}
	})

	t.Run("erased only by age", func(t *testing.T) {
		db.fresh(t)
		mustExec(t, db.owner, `INSERT INTO audit_log (at, kind, actor, action) VALUES
			(now() - interval '366 days', 'important', 'cli', 'old_important'),
			(now() - interval '364 days', 'important', 'cli', 'kept_important'),
			(now() - interval '31 days', 'routine', 'admin', 'old_routine'),
			(now() - interval '31 days', 'routine', 'admin', 'old_routine'),
			(now() - interval '29 days', 'routine', 'admin', 'kept_routine')`)
		if n, err := db.app.EraseOldAudit(ctx, 2); err != nil || n != 3 {
			t.Errorf("erased %d, %v; want 3", n, err)
		}
		if db.count(t, "SELECT count(*) FROM audit_log") != 2 || db.entries(t, "kept_important")+db.entries(t, "kept_routine") != 2 {
			t.Error("the wrong entries were erased")
		}
		if _, err := db.app.EraseOldAudit(ctx, 0); err == nil {
			t.Error("a batch size of 0 was accepted")
		}
	})

	t.Run("a table of the same name can't trick the erase function", func(t *testing.T) {
		db.fresh(t)
		mustExec(t, db.owner, "INSERT INTO audit_log (at, kind, actor, action) VALUES (now() - interval '2 years', 'important', 'cli', 'old')")
		var temp bool
		if err := db.owner.QueryRow(ctx, "SELECT has_database_privilege('shortlink_app', current_database(), 'TEMP')").Scan(&temp); err != nil || temp {
			t.Errorf("the app role can make temporary tables: %v, %v", temp, err)
		}
		var path string
		if err := db.owner.QueryRow(ctx, "SELECT array_to_string(proconfig, ',') FROM pg_proc WHERE proname = 'erase_old_audit' AND prosecdef").Scan(&path); err != nil ||
			!strings.HasSuffix(path, "shortlink, pg_temp") {
			t.Errorf("search path = %q, %v", path, err)
		}
	})
}

func TestAdminCleanup(t *testing.T) {
	db := newAdminDB(t)
	ctx := context.Background()

	t.Run("sessions", func(t *testing.T) {
		for name, tt := range map[string]struct {
			seen, expires time.Duration
			want          int64
		}{
			"in use":  {-29 * time.Minute, time.Hour, 0},
			"idle":    {-30 * time.Minute, time.Hour, 1},
			"expired": {-time.Minute, 0, 1},
		} {
			db.fresh(t)
			if _, err := db.owner.Exec(ctx, "INSERT INTO admin_sessions (token_hash, admin_id, created_at, last_seen_at, expires_at, failed_before) VALUES ($1, 1, $2, $2, $3, 0)",
				hashOf(1), adminNow.Add(tt.seen), adminNow.Add(tt.expires)); err != nil {
				t.Fatal(err)
			}
			if n, err := db.app.DeleteOldSessions(ctx, adminNow); err != nil || n != tt.want {
				t.Errorf("%s: deleted %d, %v; want %d", name, n, err, tt.want)
			}
		}
	})

	t.Run("waits", func(t *testing.T) {
		db.fresh(t)
		add := func(n int, failed time.Duration, until time.Duration, blocked bool) {
			t.Helper()
			if _, err := db.owner.Exec(ctx, "INSERT INTO login_waits (visitor_hash, fails, last_failed_at, wait_until, blocked) VALUES ($1, 5, $2, $3, $4)",
				visitorHash(n), adminNow.Add(failed), adminNow.Add(until), blocked); err != nil {
				t.Fatal(err)
			}
		}
		const day = 24 * time.Hour
		add(1, -7*day, -6*day, false)             // a week since the last failure
		add(2, -7*day+time.Second, -6*day, false) // not quite
		add(3, -30*day, 0, true)                  // block over
		add(4, -20*day, 10*day, true)             // still blocked
		if n, err := db.app.DeleteOldWaits(ctx, adminNow); err != nil || n != 2 {
			t.Errorf("deleted %d, %v; want 2", n, err)
		}
		for n, want := range map[int]int{1: 0, 2: 1, 3: 0, 4: 1} {
			if got := db.count(t, "SELECT count(*) FROM login_waits WHERE visitor_hash = $1", visitorHash(n)); got != want {
				t.Errorf("visitor %d: %d rows, want %d", n, got, want)
			}
		}
	})

	t.Run("invite labels", func(t *testing.T) {
		cutoff := adminNow.Add(-90 * 24 * time.Hour)
		if _, err := db.owner.Exec(ctx, `INSERT INTO invite_codes (code_hash, label, max_uses, expires_at, revoked_at) VALUES
			($1, 'expired long ago', 1, $5, NULL),
			($2, 'revoked long ago', 1, $6, $5),
			($3, 'expired lately', 1, $6, NULL),
			($4, 'active', 1, 'infinity', NULL)`,
			hashOf(1), hashOf(2), hashOf(3), hashOf(4), cutoff.Add(-time.Second), cutoff.Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		if n, err := NewInvites(db.links.pool).ClearOldLabels(ctx, cutoff); err != nil || n != 2 {
			t.Errorf("blanked %d, %v; want 2", n, err)
		}
		if db.count(t, "SELECT count(*) FROM invite_codes WHERE label IN ('expired lately', 'active')") != 2 {
			t.Error("a label was blanked too soon")
		}
	})
}

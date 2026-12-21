package store

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/PjnSai/shortlink/internal/codegen"
)

func newLinkStore(t *testing.T) (*Links, string) {
	t.Helper()
	migratorURL, appURL := startPostgres(t)
	ctx := context.Background()
	var out bytes.Buffer
	if err := Migrate(ctx, migratorURL, "up", &out); err != nil {
		t.Fatalf("migrate up: %v\n%s", err, out.String())
	}
	pool, err := pgxpool.New(ctx, appURL)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return NewLinks(pool), migratorURL
}

func testLink(id int64, code string) NewLink {
	return NewLink{
		ID:              id,
		Code:            code,
		TargetURL:       "https://example.com/" + code,
		TargetHost:      "example.com",
		ManageTokenHash: bytes.Repeat([]byte{1}, 32),
	}
}

// roomy caps never get in the way of tests about other things.
var roomy = Caps{Day: time.Date(2026, 12, 19, 0, 0, 0, 0, time.UTC), Daily: 1_000_000, Stored: 1_000_000}

func wantCheckViolation(t *testing.T, err error) {
	t.Helper()
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "23514" {
		t.Fatalf("want check violation (23514), got %v", err)
	}
}

func TestLinks(t *testing.T) {
	s, migratorURL := newLinkStore(t)
	ctx := context.Background()

	t.Run("insert then read back", func(t *testing.T) {
		id, err := s.NextID(ctx)
		if err != nil {
			t.Fatal(err)
		}
		expires := time.Now().Add(time.Hour).UTC().Truncate(time.Microsecond)
		in := testLink(id, "abc1234")
		in.ExpiresAt = &expires

		created, err := s.Insert(ctx, in, roomy)
		if err != nil {
			t.Fatalf("Insert: %v", err)
		}
		if created.Status != StatusActive || created.CreatedAt.IsZero() {
			t.Errorf("Insert returned %+v", created)
		}

		got, err := s.ByCode(ctx, "abc1234")
		if err != nil {
			t.Fatalf("ByCode: %v", err)
		}
		if got.ID != id || got.TargetURL != in.TargetURL || got.TargetHost != "example.com" || got.Status != StatusActive {
			t.Errorf("ByCode = %+v", got)
		}
		if got.ExpiresAt == nil || !got.ExpiresAt.Equal(expires) {
			t.Errorf("ExpiresAt = %v, want %v", got.ExpiresAt, expires)
		}
	})

	t.Run("codes are case-sensitive", func(t *testing.T) {
		if _, err := s.ByCode(ctx, "ABC1234"); !errors.Is(err, ErrNotFound) {
			t.Errorf("ByCode(ABC1234) error = %v, want ErrNotFound", err)
		}
	})

	t.Run("unknown code", func(t *testing.T) {
		if _, err := s.ByCode(ctx, "zzzzzzz"); !errors.Is(err, ErrNotFound) {
			t.Errorf("error = %v, want ErrNotFound", err)
		}
	})

	t.Run("duplicate code", func(t *testing.T) {
		id, _ := s.NextID(ctx)
		if _, err := s.Insert(ctx, testLink(id, "dup1234"), roomy); err != nil {
			t.Fatal(err)
		}
		id2, _ := s.NextID(ctx)
		if _, err := s.Insert(ctx, testLink(id2, "dup1234"), roomy); !errors.Is(err, ErrCodeTaken) {
			t.Errorf("error = %v, want ErrCodeTaken", err)
		}
	})

	t.Run("200 parallel creates give 200 unique codes", func(t *testing.T) {
		gen, err := codegen.New(bytes.Repeat([]byte{42}, codegen.MinKeyLength))
		if err != nil {
			t.Fatal(err)
		}
		const n = 200
		codes := make(chan string, n)
		errs := make(chan error, n)
		var wg sync.WaitGroup
		for range n {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					id, err := s.NextID(ctx)
					if err != nil {
						errs <- err
						return
					}
					code, err := gen.Code(id)
					if errors.Is(err, codegen.ErrReserved) {
						continue
					}
					if err != nil {
						errs <- err
						return
					}
					if _, err := s.Insert(ctx, testLink(id, code), roomy); err != nil {
						errs <- err
						return
					}
					codes <- code
					return
				}
			}()
		}
		wg.Wait()
		close(codes)
		close(errs)

		for err := range errs {
			t.Errorf("create failed: %v", err)
		}
		seen := map[string]bool{}
		for c := range codes {
			if seen[c] {
				t.Errorf("code %q handed out twice", c)
			}
			seen[c] = true
		}
		if len(seen) != n {
			t.Errorf("got %d unique codes, want %d", len(seen), n)
		}
	})

	t.Run("database refuses bad rows", func(t *testing.T) {
		id, _ := s.NextID(ctx)

		bad := testLink(id, "short")
		_, err := s.Insert(ctx, bad, roomy)
		wantCheckViolation(t, err)

		bad = testLink(id, "bad-123")
		_, err = s.Insert(ctx, bad, roomy)
		wantCheckViolation(t, err)

		bad = testLink(id, "long123")
		bad.TargetURL = "https://example.com/" + strings.Repeat("a", 2048)
		_, err = s.Insert(ctx, bad, roomy)
		wantCheckViolation(t, err)

		bad = testLink(id, "hash123")
		bad.ManageTokenHash = []byte("too short")
		_, err = s.Insert(ctx, bad, roomy)
		wantCheckViolation(t, err)

		_, err = s.pool.Exec(ctx, "UPDATE links SET status = 'deleted' WHERE code = 'abc1234'")
		wantCheckViolation(t, err)
	})

	t.Run("set status", func(t *testing.T) {
		id, _ := s.NextID(ctx)
		if _, err := s.Insert(ctx, testLink(id, "sts1234"), roomy); err != nil {
			t.Fatal(err)
		}
		if err := s.SetStatus(ctx, "sts1234", StatusDisabled); err != nil {
			t.Fatalf("disable: %v", err)
		}
		if got, _ := s.ByCode(ctx, "sts1234"); got.Status != StatusDisabled {
			t.Errorf("status after disable = %q", got.Status)
		}
		if err := s.SetStatus(ctx, "sts1234", StatusActive); err != nil {
			t.Fatalf("enable: %v", err)
		}
		if got, _ := s.ByCode(ctx, "sts1234"); got.Status != StatusActive {
			t.Errorf("status after enable = %q", got.Status)
		}
		if err := s.SetStatus(ctx, "nope123", StatusDisabled); !errors.Is(err, ErrNotFound) {
			t.Errorf("unknown code: error = %v, want ErrNotFound", err)
		}
		wantCheckViolation(t, s.SetStatus(ctx, "sts1234", "deleted"))
	})

	t.Run("lookups are counted", func(t *testing.T) {
		n := 0
		s.OnLookup = func() { n++ }
		t.Cleanup(func() { s.OnLookup = nil })
		_, _ = s.ByCode(ctx, "abc1234")
		_, _ = s.ByCode(ctx, "zzzzzzz")
		if n != 2 {
			t.Errorf("OnLookup called %d times, want 2", n)
		}
	})

	t.Run("blocked domains", func(t *testing.T) {
		if _, err := s.pool.Exec(ctx, "INSERT INTO blocked_domains (domain, reason) VALUES ('evil.example', 'test')"); err != nil {
			t.Fatal(err)
		}
		blocked, err := s.IsBlocked(ctx, []string{"a.evil.example", "evil.example", "example"})
		if err != nil || !blocked {
			t.Errorf("parent domain: blocked=%v err=%v", blocked, err)
		}
		blocked, err = s.IsBlocked(ctx, []string{"good.example", "example"})
		if err != nil || blocked {
			t.Errorf("other domain: blocked=%v err=%v", blocked, err)
		}
		_, err = s.pool.Exec(ctx, "INSERT INTO blocked_domains (domain) VALUES ('UPPER.example')")
		wantCheckViolation(t, err)
	})

	t.Run("app role cannot touch the sequence settings", func(t *testing.T) {
		_, err := s.pool.Exec(ctx, "ALTER SEQUENCE links_id_seq RESTART WITH 1")
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "42501" {
			t.Errorf("want permission denied (42501), got %v", err)
		}
	})

	// Runs last because it uses up the sequence.
	t.Run("sequence stops at the largest id codegen accepts", func(t *testing.T) {
		migrator := connect(t, migratorURL)
		mustExec(t, migrator, "SELECT setval('links_id_seq', 4398046511102)")

		id, err := s.NextID(ctx)
		if err != nil || id != codegen.MaxID {
			t.Fatalf("NextID = %d, %v, want %d", id, err, int64(codegen.MaxID))
		}
		_, err = s.NextID(ctx)
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != "2200H" {
			t.Errorf("want sequence limit error (2200H), got %v", err)
		}
	})
}

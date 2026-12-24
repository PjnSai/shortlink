package cleanup

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/PjnSai/shortlink/internal/config"
)

type fakeStore struct {
	mu       sync.Mutex
	runs     int
	expired  time.Time
	batch    int
	hashes   time.Time
	counters time.Time
	labels   time.Time
	sessions time.Time
	waits    time.Time
	audit    int
	failOn   string
	// slow makes DeleteExpired wait until its context ends, like a database
	// that has stopped answering.
	slow bool
	ran  chan struct{}
}

func (f *fakeStore) DeleteExpired(ctx context.Context, before time.Time, batch int) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.runs++
	f.expired, f.batch = before, batch
	if f.slow {
		<-ctx.Done()
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	if f.failOn == KindExpiredLinks {
		return 0, errors.New("database down")
	}
	return 3, nil
}

func (f *fakeStore) ClearCreatorHashes(_ context.Context, before time.Time) (int64, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.hashes = before
	if f.failOn == KindCreatorHashes {
		return 0, errors.New("database down")
	}
	return 2, nil
}

func (f *fakeStore) DeleteOldCounters(_ context.Context, before time.Time) (int64, error) {
	f.mu.Lock()
	f.counters = before
	f.mu.Unlock()
	if f.ran != nil {
		f.ran <- struct{}{}
	}
	return 1, nil
}

func (f *fakeStore) ClearOldLabels(_ context.Context, before time.Time) (int64, error) {
	f.labels = before
	return 4, nil
}

func (f *fakeStore) DeleteOldSessions(_ context.Context, now time.Time) (int64, error) {
	f.sessions = now
	return 5, nil
}

func (f *fakeStore) DeleteOldWaits(_ context.Context, now time.Time) (int64, error) {
	f.waits = now
	return 6, nil
}

func (f *fakeStore) EraseOldAudit(_ context.Context, batch int) (int64, error) {
	f.audit = batch
	return 7, nil
}

type fakeCounters struct {
	mu      sync.Mutex
	cleaned map[string]int64
	failed  int
}

func (c *fakeCounters) Cleaned(kind string, n int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.cleaned[kind] += n
}

func (c *fakeCounters) CleanupFailed() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.failed++
}

func testLimits() config.CleanupLimits {
	return config.CleanupLimits{
		Interval:             time.Hour,
		Timeout:              time.Minute,
		BatchSize:            1000,
		ExpiredGrace:         7 * 24 * time.Hour,
		CreatorHashRetention: 30 * 24 * time.Hour,
		CounterRetention:     30 * 24 * time.Hour,
		InviteLabelRetention: 90 * 24 * time.Hour,
	}
}

var fixedNow = time.Date(2026, 12, 19, 10, 30, 0, 0, time.UTC)

func newTestJob(s *fakeStore) (*Job, *fakeCounters) {
	c := &fakeCounters{cleaned: map[string]int64{}}
	j := New(s, testLimits(), slog.New(slog.NewTextHandler(io.Discard, nil)), c)
	j.now = func() time.Time { return fixedNow }
	return j, c
}

func TestCutoffsComeFromTheRetentionSettings(t *testing.T) {
	s := &fakeStore{}
	j, c := newTestJob(s)
	if err := j.RunOnce(context.Background()); err != nil {
		t.Fatal(err)
	}

	if want := time.Date(2026, 12, 12, 10, 30, 0, 0, time.UTC); !s.expired.Equal(want) {
		t.Errorf("expired links cutoff = %v, want %v (7 days back)", s.expired, want)
	}
	if s.batch != 1000 {
		t.Errorf("batch = %d, want 1000", s.batch)
	}
	if want := time.Date(2026, 11, 19, 10, 30, 0, 0, time.UTC); !s.hashes.Equal(want) {
		t.Errorf("creator hash cutoff = %v, want %v (30 days back)", s.hashes, want)
	}
	// Counters are kept by whole UTC days.
	if want := time.Date(2026, 11, 19, 0, 0, 0, 0, time.UTC); !s.counters.Equal(want) {
		t.Errorf("counter cutoff = %v, want %v", s.counters, want)
	}
	if want := time.Date(2026, 9, 20, 10, 30, 0, 0, time.UTC); !s.labels.Equal(want) {
		t.Errorf("invite label cutoff = %v, want %v (90 days back)", s.labels, want)
	}
	if !s.sessions.Equal(fixedNow) || !s.waits.Equal(fixedNow) || s.audit != 1000 {
		t.Errorf("admin steps got %v, %v and batch %d", s.sessions, s.waits, s.audit)
	}
	if c.cleaned[KindInviteLabels] != 4 || c.cleaned[KindSessions] != 5 || c.cleaned[KindLoginWaits] != 6 || c.cleaned[KindAudit] != 7 {
		t.Errorf("admin metrics = %v", c.cleaned)
	}
	if c.cleaned[KindExpiredLinks] != 3 || c.cleaned[KindCreatorHashes] != 2 || c.cleaned[KindCounters] != 1 {
		t.Errorf("metrics = %v", c.cleaned)
	}
}

func TestOneFailedStepDoesntStopTheRest(t *testing.T) {
	s := &fakeStore{failOn: KindExpiredLinks}
	j, c := newTestJob(s)
	if err := j.RunOnce(context.Background()); err == nil {
		t.Error("expected the failure to be returned")
	}
	if s.hashes.IsZero() || s.counters.IsZero() || s.labels.IsZero() || s.sessions.IsZero() || s.waits.IsZero() || s.audit == 0 {
		t.Error("later steps were skipped after a failure")
	}
	if c.failed != 1 {
		t.Errorf("failures counted = %d, want 1", c.failed)
	}
}

func TestRunCleansAtStartupAndStops(t *testing.T) {
	s := &fakeStore{ran: make(chan struct{}, 1)}
	j, _ := newTestJob(s)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		j.Run(ctx)
		close(done)
	}()

	select {
	case <-s.ran:
	case <-time.After(5 * time.Second):
		t.Fatal("no run at startup; the interval is an hour so it must not wait for it")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Run didn't return after cancel")
	}
}

// Stopping the server mid-run isn't a failure, so it shouldn't be logged
// or counted as one.
func TestStoppingIsNotAFailure(t *testing.T) {
	s := &fakeStore{}
	j, c := newTestJob(s)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := j.RunOnce(ctx); err != nil {
		t.Errorf("RunOnce after cancel = %v, want nil", err)
	}
	if c.failed != 0 {
		t.Errorf("failures counted = %d, want 0", c.failed)
	}
}

// A run that times out on its own is a real failure.
func TestTimeoutIsAFailure(t *testing.T) {
	s := &fakeStore{slow: true}
	j, c := newTestJob(s)
	j.limits.Timeout = 20 * time.Millisecond
	if err := j.RunOnce(context.Background()); err == nil {
		t.Error("a timed-out run returned nil")
	}
	if c.failed == 0 {
		t.Error("a timed-out run wasn't counted as a failure")
	}
}

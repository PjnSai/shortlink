package limits

import (
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func newTestLimiter(burst int, every, idle time.Duration, maxClients int) (*Limiter, *clock) {
	l := NewLimiter(burst, every, idle, maxClients)
	clk := &clock{t: time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)}
	l.now = clk.now
	return l, clk
}

func TestBurstThenRefuse(t *testing.T) {
	l, _ := newTestLimiter(3, time.Minute, 10*time.Minute, 100)
	for i := range 3 {
		if ok, _ := l.Allow("a"); !ok {
			t.Fatalf("request %d refused inside the burst", i+1)
		}
	}
	ok, wait := l.Allow("a")
	if ok {
		t.Fatal("request past the burst was allowed")
	}
	if wait <= 0 || wait > time.Minute {
		t.Errorf("wait = %v, want between 0 and 1m", wait)
	}
}

func TestTokensComeBackOverTime(t *testing.T) {
	l, clk := newTestLimiter(1, 6*time.Minute, time.Hour, 100)
	if ok, _ := l.Allow("a"); !ok {
		t.Fatal("first request refused")
	}
	clk.advance(2 * time.Minute)
	ok, wait := l.Allow("a")
	if ok {
		t.Fatal("allowed before a token came back")
	}
	// Rounding in the float maths can add a nanosecond or so.
	if wait < 4*time.Minute || wait > 4*time.Minute+time.Millisecond {
		t.Errorf("wait = %v, want 4m (6m between tokens, 2m gone)", wait)
	}
	clk.advance(wait)
	if ok, _ := l.Allow("a"); !ok {
		t.Error("refused after waiting the time it gave")
	}
}

func TestVisitorsHaveSeparateBuckets(t *testing.T) {
	l, _ := newTestLimiter(1, time.Hour, time.Hour, 100)
	if ok, _ := l.Allow("a"); !ok {
		t.Fatal("a refused")
	}
	if ok, _ := l.Allow("a"); ok {
		t.Fatal("a allowed twice")
	}
	if ok, _ := l.Allow("b"); !ok {
		t.Error("b refused because of a")
	}
}

func TestIdleBucketsAreDropped(t *testing.T) {
	l, clk := newTestLimiter(1, time.Hour, 10*time.Minute, 100)
	for i := range 50 {
		l.Allow(strconv.Itoa(i))
	}
	if l.Len() != 50 {
		t.Fatalf("Len = %d, want 50", l.Len())
	}
	clk.advance(5 * time.Minute)
	l.Allow("0") // still in use
	clk.advance(6 * time.Minute)
	l.Allow("new")
	if l.Len() != 2 {
		t.Errorf("Len = %d, want 2 (only \"0\" and \"new\" used in the last 10m)", l.Len())
	}
}

func TestMemoryStaysBounded(t *testing.T) {
	l, clk := newTestLimiter(1, time.Hour, time.Hour, 10)
	for i := range 1000 {
		clk.advance(time.Millisecond)
		l.Allow(strconv.Itoa(i))
		if l.Len() > 10 {
			t.Fatalf("Len = %d after %d visitors, want at most 10", l.Len(), i+1)
		}
	}
	// The most recent visitor kept its bucket, so it's still limited.
	if ok, _ := l.Allow("999"); ok {
		t.Error("most recent visitor lost its bucket")
	}
}

func TestParallelRequestsCantOvershoot(t *testing.T) {
	l, _ := newTestLimiter(10, time.Hour, time.Hour, 100)
	var allowed atomic.Int64
	var wg sync.WaitGroup
	for range 200 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if ok, _ := l.Allow("a"); ok {
				allowed.Add(1)
			}
		}()
	}
	wg.Wait()
	if allowed.Load() != 10 {
		t.Errorf("%d of 200 parallel requests allowed, want exactly the burst of 10", allowed.Load())
	}
}

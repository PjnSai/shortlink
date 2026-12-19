package cache

import (
	"testing"
	"time"
)

type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time          { return c.t }
func (c *fakeClock) advance(d time.Duration) { c.t = c.t.Add(d) }

func TestBreakerOpensAfterLimitInARow(t *testing.T) {
	clock := &fakeClock{t: time.Date(2026, 12, 17, 9, 0, 0, 0, time.UTC)}
	b := newBreaker(5, 30*time.Second, clock.now)

	for i := 1; i <= 4; i++ {
		if b.failure() {
			t.Fatalf("opened after %d failures, want 5", i)
		}
		if !b.allow() {
			t.Fatalf("not allowing calls after %d failures", i)
		}
	}
	if !b.failure() {
		t.Fatal("fifth failure did not open the breaker")
	}
	if b.allow() {
		t.Fatal("open breaker still allows calls")
	}

	clock.advance(29 * time.Second)
	if b.allow() {
		t.Fatal("allowed calls before the cooldown ended")
	}
	clock.advance(time.Second)
	if !b.allow() {
		t.Fatal("still closed to calls after the cooldown")
	}
}

func TestBreakerSuccessResetsTheCount(t *testing.T) {
	clock := &fakeClock{t: time.Now()}
	b := newBreaker(3, time.Minute, clock.now)

	b.failure()
	b.failure()
	b.success()
	b.failure()
	b.failure()
	if !b.allow() {
		t.Fatal("failures that weren't in a row opened the breaker")
	}
}

func TestBreakerReopensOnFirstFailureAfterCooldown(t *testing.T) {
	clock := &fakeClock{t: time.Now()}
	b := newBreaker(5, 30*time.Second, clock.now)
	for range 5 {
		b.failure()
	}
	clock.advance(30 * time.Second)

	if !b.failure() {
		t.Fatal("a failure straight after the cooldown should reopen the breaker")
	}
	if b.allow() {
		t.Fatal("breaker allows calls after reopening")
	}

	clock.advance(30 * time.Second)
	b.success()
	for i := 1; i <= 4; i++ {
		if b.failure() {
			t.Fatalf("after a success it reopened on failure %d, want 5", i)
		}
	}
}

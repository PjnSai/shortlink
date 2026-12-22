package invites

import (
	"bytes"
	"context"
	"errors"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestNewCode(t *testing.T) {
	shape := regexp.MustCompile(`^([A-Z2-7]{4}-){5}[A-Z2-7]{4}$`)
	seen := map[string]bool{}
	for range 200 {
		code, hash, err := NewCode()
		if err != nil {
			t.Fatal(err)
		}
		if !shape.MatchString(code) || seen[code] {
			t.Fatalf("bad or repeated code %q", code)
		}
		seen[code] = true
		if got, ok := Hash(code); !ok || !bytes.Equal(got, hash) || len(hash) != 32 {
			t.Fatalf("Hash(%q) doesn't match the hash to store", code)
		}
	}
}

func TestHashIgnoresHowTheCodeIsTyped(t *testing.T) {
	const code = "ABCD-EFGH-IJKL-MNOP-QRST-2345"
	want, ok := Hash(code)
	if !ok {
		t.Fatal("a normal code was refused")
	}
	for _, typed := range []string{
		"abcd-efgh-ijkl-mnop-qrst-2345",
		"ABCDEFGHIJKLMNOPQRST2345",
		"  abcd efgh ijkl mnop qrst 2345\n",
		"ABCD\u2013EFGH\u2013IJKL\u2013MNOP\u2013QRST\u20132345",
	} {
		if got, ok := Hash(typed); !ok || !bytes.Equal(got, want) {
			t.Errorf("%q isn't treated as the same code", typed)
		}
	}
	for _, bad := range []string{
		"", "ABCD", code + "A", strings.Replace(code, "A", "1", 1), strings.Replace(code, "A", "=", 1),
		"ABCD-EFGH-IJKL-MNOP-QRST-234\u00e9", strings.Repeat("A", 4000),
	} {
		if _, ok := Hash(bad); ok {
			t.Errorf("%.30q was accepted", bad)
		}
	}
}

type fakeSettings struct {
	mu    sync.Mutex
	mode  *bool
	err   error
	block bool
	reads int
}

func (f *fakeSettings) InviteMode(ctx context.Context) (*bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reads++
	if f.block {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	return f.mode, f.err
}

func required(t *testing.T, m *Mode) bool {
	t.Helper()
	on, err := m.Required(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return on
}

func TestModeFallsBackWhenNeverSet(t *testing.T) {
	for _, fallback := range []bool{true, false} {
		m := NewMode(&fakeSettings{}, fallback, time.Minute, time.Second)
		if got := required(t, m); got != fallback {
			t.Errorf("Required = %v, want the fallback %v", got, fallback)
		}
	}
	off := false
	if required(t, NewMode(&fakeSettings{mode: &off}, true, time.Minute, time.Second)) {
		t.Error("a stored value should win over the fallback")
	}
}

func TestModeIsReadOnDemandAndRemembered(t *testing.T) {
	on, off := true, false
	s := &fakeSettings{mode: &off}
	m := NewMode(s, true, 10*time.Second, time.Second)
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	m.now = func() time.Time { return now }
	if s.reads != 0 {
		t.Fatal("read before anyone asked")
	}

	required(t, m)
	s.mode = &on
	now = now.Add(9 * time.Second)
	if required(t, m) || s.reads != 1 {
		t.Errorf("inside the cache time: %d reads, want 1 and the old answer", s.reads)
	}
	now = now.Add(time.Second)
	if !required(t, m) || s.reads != 2 {
		t.Errorf("after the cache time: %d reads, want 2 and the new answer", s.reads)
	}
}

func TestModeErrorsAreReportedAndNotRemembered(t *testing.T) {
	off := false
	s := &fakeSettings{mode: &off}
	m := NewMode(s, false, 10*time.Second, time.Second)
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	m.now = func() time.Time { return now }
	required(t, m)

	// An old answer isn't used once it's out of date.
	now = now.Add(time.Minute)
	s.err = errors.New("database down")
	if _, err := m.Required(context.Background()); err == nil {
		t.Fatal("a failed read was hidden")
	}
	s.err = nil
	if required(t, m) || s.reads != 3 {
		t.Errorf("reads = %d, want a fresh read after the failure", s.reads)
	}
}

func TestModeGivesUpOnASlowDatabase(t *testing.T) {
	m := NewMode(&fakeSettings{block: true}, false, time.Minute, 20*time.Millisecond)
	if _, err := m.Required(context.Background()); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("error = %v, want a timeout", err)
	}
}

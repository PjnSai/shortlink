package codegen

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeRecords struct {
	mu          sync.Mutex
	fingerprint string
	mixed, ok   bool
	err         error
	// first is saved by another server just before ours.
	first string

	codes []string // stored under ids 1, 2, 3...
	scans int
	hold  chan struct{}
}

func (f *fakeRecords) CodegenKey(context.Context) (fingerprint string, mixed, ok bool, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.fingerprint, f.mixed, f.ok, f.err
}

func (f *fakeRecords) SaveCodegenKey(_ context.Context, fingerprint string, mixed bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.first != "" {
		f.fingerprint, f.ok = f.first, true
	}
	if !f.ok {
		f.fingerprint, f.mixed, f.ok = fingerprint, mixed, true
	}
	return nil
}

func (f *fakeRecords) EachCode(ctx context.Context, fn func(id int64, code string)) error {
	if f.hold != nil {
		select {
		case <-f.hold:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.scans++
	for i, code := range f.codes {
		fn(int64(i+1), code)
	}
	return nil
}

func TestKeyCheck(t *testing.T) {
	ctx := context.Background()
	g, other := newGen(t, testKey(1)), newGen(t, testKey(2))
	mine := func(id int64) string { return mustCode(t, g, id) }
	theirs := func(id int64) string { return mustCode(t, other, id) }

	tests := []struct {
		name    string
		records *fakeRecords
		wantErr error
		mixed   bool
		scans   int
		saved   bool
	}{
		{"no links yet", &fakeRecords{}, nil, false, 1, true},
		{"every link matches", &fakeRecords{codes: []string{mine(1), mine(2), mine(3)}}, nil, false, 1, true},
		{"oldest link from another key", &fakeRecords{codes: []string{theirs(1), mine(2), mine(3)}}, nil, true, 1, true},
		{"only a middle link from another key", &fakeRecords{codes: []string{mine(1), theirs(2), mine(3)}}, nil, true, 1, true},
		{"newest link from another key", &fakeRecords{codes: []string{mine(1), mine(2), theirs(3)}}, ErrKeyMismatch, false, 1, false},
		{"right fingerprint", &fakeRecords{ok: true, fingerprint: g.Fingerprint()}, nil, false, 0, true},
		{"right fingerprint, mixed links", &fakeRecords{ok: true, mixed: true, fingerprint: g.Fingerprint()}, nil, true, 0, true},
		{"another key's fingerprint", &fakeRecords{ok: true, fingerprint: other.Fingerprint()}, ErrKeyMismatch, false, 0, true},
		{"damaged fingerprint", &fakeRecords{ok: true}, ErrKeyMismatch, false, 0, true},
		{"another server saved its key first", &fakeRecords{first: other.Fingerprint()}, ErrKeyMismatch, false, 1, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			k := NewKeyCheck(g, tt.records, tt.records, time.Second)
			for range 2 {
				if err := k.Confirm(ctx); !errors.Is(err, tt.wantErr) {
					t.Fatalf("error = %v, want %v", err, tt.wantErr)
				}
			}
			if k.Mixed() != tt.mixed || tt.records.scans != tt.scans || tt.records.ok != tt.saved {
				t.Errorf("mixed %v, scans %d, saved %v; want %v, %d, %v",
					k.Mixed(), tt.records.scans, tt.records.ok, tt.mixed, tt.scans, tt.saved)
			}
		})
	}
}

func TestKeyCheckTriesAgainAfterAnError(t *testing.T) {
	f := &fakeRecords{err: errors.New("database down")}
	k := NewKeyCheck(newGen(t, testKey(1)), f, f, time.Second)
	if err := k.Confirm(context.Background()); err == nil || errors.Is(err, ErrKeyMismatch) {
		t.Fatalf("error = %v, want the database error", err)
	}
	f.err = nil
	if err := k.Confirm(context.Background()); err != nil {
		t.Errorf("after the database came back: %v", err)
	}
}

func TestOneCreateLeavingDoesNotStopTheKeyCheck(t *testing.T) {
	f := &fakeRecords{hold: make(chan struct{})}
	k := NewKeyCheck(newGen(t, testKey(1)), f, f, time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := k.Confirm(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("error = %v, want a timeout", err)
	}
	close(f.hold)
	if err := k.Confirm(context.Background()); err != nil {
		t.Fatal(err)
	}
	if f.scans != 1 {
		t.Errorf("codes read %d times, want 1", f.scans)
	}
}

func TestKeyCheckHasATimeLimit(t *testing.T) {
	f := &fakeRecords{hold: make(chan struct{})}
	k := NewKeyCheck(newGen(t, testKey(1)), f, f, 20*time.Millisecond)
	if err := k.Confirm(context.Background()); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("error = %v, want a timeout", err)
	}
}

func TestFingerprint(t *testing.T) {
	a, b := newGen(t, testKey(1)), newGen(t, testKey(2))
	if a.Fingerprint() != newGen(t, testKey(1)).Fingerprint() || a.Fingerprint() == b.Fingerprint() {
		t.Error("the fingerprint should depend on the key and nothing else")
	}
	if len(a.Fingerprint()) != 64 || strings.Contains(a.Fingerprint(), strings.Repeat("01", 8)) {
		t.Errorf("fingerprint = %q", a.Fingerprint())
	}
}

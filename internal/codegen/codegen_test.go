package codegen

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"errors"
	"strings"
	"testing"
)

func testKey(b byte) []byte {
	return bytes.Repeat([]byte{b}, MinKeyLength)
}

func newGen(t *testing.T, key []byte) *Generator {
	t.Helper()
	g, err := New(key)
	if err != nil {
		t.Fatal(err)
	}
	return g
}

func TestNoCollisionsAcrossAMillionIDs(t *testing.T) {
	g := newGen(t, testKey(1))
	seen := make(map[string]int64, 1_000_000)
	for id := int64(1); id <= 1_000_000; id++ {
		code, err := g.Code(id)
		if errors.Is(err, ErrReserved) {
			continue
		}
		if err != nil {
			t.Fatalf("id %d: %v", id, err)
		}
		if !Valid(code) {
			t.Fatalf("id %d gave %q, which is not a valid code", id, code)
		}
		if other, ok := seen[code]; ok {
			t.Fatalf("ids %d and %d both gave %q", other, id, code)
		}
		seen[code] = id
	}
}

func TestEveryValueFitsInSevenCharacters(t *testing.T) {
	g := newGen(t, testKey(2))
	h := hmac.New(sha256.New, g.key)
	// Ids near the top of the range are the ones most likely to land
	// outside 62^7 after one pass, so check the walk brings them back.
	for id := int64(MaxID); id > MaxID-50_000; id-- {
		code, err := g.Code(id)
		if errors.Is(err, ErrReserved) {
			continue
		}
		if err != nil {
			t.Fatalf("id %d: %v", id, err)
		}
		if len(code) != Length {
			t.Fatalf("id %d gave %q", id, code)
		}
	}
	// Sanity check that cycle walking is actually exercised.
	walked := 0
	for id := uint64(1); id <= 10_000; id++ {
		if permute(h, id) >= codeSpace {
			walked++
		}
	}
	if walked == 0 {
		t.Error("no value needed a second pass; the cycle walk is untested")
	}
}

func TestSameKeySameCodes(t *testing.T) {
	a := newGen(t, testKey(3))
	b := newGen(t, testKey(3))
	for id := int64(1); id <= 1000; id++ {
		ca, _ := a.Code(id)
		cb, _ := b.Code(id)
		if ca != cb {
			t.Fatalf("id %d: %q vs %q", id, ca, cb)
		}
	}
}

func TestDifferentKeyDifferentCodes(t *testing.T) {
	a := newGen(t, testKey(4))
	b := newGen(t, testKey(5))
	same := 0
	for id := int64(1); id <= 1000; id++ {
		ca, _ := a.Code(id)
		cb, _ := b.Code(id)
		if ca == cb {
			same++
		}
	}
	if same > 0 {
		t.Errorf("%d of 1000 codes were the same under two different keys", same)
	}
}

// Pins the output for a fixed key. If this fails, the algorithm changed, and
// new codes could collide with ones already stored.
func TestKnownCodes(t *testing.T) {
	g := newGen(t, testKey(7))
	want := map[int64]string{
		1:     "Qdg8qaE",
		2:     "4Lrz4fA",
		3:     "tsar5Ws",
		1000:  "X6IVGnv",
		MaxID: "F8AxOqf",
	}
	for id, code := range want {
		got, err := g.Code(id)
		if err != nil {
			t.Fatalf("id %d: %v", id, err)
		}
		if got != code {
			t.Errorf("Code(%d) = %q, want %q", id, got, code)
		}
	}
}

func TestConsecutiveIDsShowNoPattern(t *testing.T) {
	g := newGen(t, testKey(8))
	prev, _ := g.Code(1)
	sharedPrefix := 0
	ascending := 0
	for id := int64(2); id <= 1001; id++ {
		code, _ := g.Code(id)
		if code[:3] == prev[:3] {
			sharedPrefix++
		}
		if code > prev {
			ascending++
		}
		prev = code
	}
	if sharedPrefix > 0 {
		t.Errorf("%d neighbouring codes share their first 3 characters", sharedPrefix)
	}
	// A counter would be ascending 1000 times out of 1000. Random-looking
	// output should be close to half.
	if ascending < 400 || ascending > 600 {
		t.Errorf("%d of 1000 neighbouring codes went up, want roughly half", ascending)
	}
}

func TestOutOfRangeIDs(t *testing.T) {
	g := newGen(t, testKey(9))
	for _, id := range []int64{-1, MaxID + 1, 1 << 62} {
		if _, err := g.Code(id); !errors.Is(err, ErrOutOfRange) {
			t.Errorf("Code(%d) error = %v, want ErrOutOfRange", id, err)
		}
	}
	if _, err := g.Code(0); err != nil {
		t.Errorf("Code(0): %v", err)
	}
}

func TestReservedCodesAreRefused(t *testing.T) {
	g := newGen(t, testKey(10))
	code, err := g.Code(42)
	if err != nil {
		t.Fatal(err)
	}
	// Pretend id 42's code is one of the server's own paths.
	g.reserved = map[string]bool{strings.ToLower(code): true}
	if _, err := g.Code(42); !errors.Is(err, ErrReserved) {
		t.Errorf("Code(42) error = %v, want ErrReserved", err)
	}
	if _, err := g.Code(43); err != nil {
		t.Errorf("Code(43) should be unaffected: %v", err)
	}
}

func TestDefaultReservedList(t *testing.T) {
	g := newGen(t, testKey(11))
	for _, path := range []string{"healthz", "metrics", "privacy"} {
		if !g.reserved[path] {
			t.Errorf("%q is not reserved", path)
		}
	}
}

func TestShortKeyIsRefused(t *testing.T) {
	if _, err := New(make([]byte, MinKeyLength-1)); err == nil {
		t.Error("expected an error for a 31-byte key")
	}
}

func TestEncodeEdges(t *testing.T) {
	if got := encode(0); got != "0000000" {
		t.Errorf("encode(0) = %q", got)
	}
	if got := encode(codeSpace - 1); got != "zzzzzzz" {
		t.Errorf("encode(62^7-1) = %q", got)
	}
}

func TestValid(t *testing.T) {
	good := []string{"abc1234", "ZZZZZZZ", "0000000"}
	bad := []string{"", "abc123", "abc12345", "abc-123", "abc 123", "abc_123", "abc123é", "../etc"}
	for _, s := range good {
		if !Valid(s) {
			t.Errorf("Valid(%q) = false", s)
		}
	}
	for _, s := range bad {
		if Valid(s) {
			t.Errorf("Valid(%q) = true", s)
		}
	}
}

package codegen

import (
	"errors"
	"testing"
)

func mustCode(t *testing.T, g *Generator, id int64) string {
	t.Helper()
	code, err := g.Code(id)
	if err != nil {
		t.Fatalf("id %d: %v", id, err)
	}
	return code
}

func TestIDReversesCode(t *testing.T) {
	g := newGen(t, testKey(1))
	check := func(id int64) {
		code, err := g.Code(id)
		if errors.Is(err, ErrReserved) {
			return
		}
		if err != nil {
			t.Fatalf("id %d: %v", id, err)
		}
		if got, ok := g.ID(code); !ok || got != id {
			t.Fatalf("ID(%q) = %d, %v; want %d", code, got, ok, id)
		}
	}
	for id := int64(0); id < 50_000; id++ {
		check(id)
	}
	// High ids need the cycle walk far more often.
	for id := int64(codeSpace - 1); id > codeSpace-50_000; id-- {
		check(id)
	}
	for _, bad := range []string{"", "abc", "abc-123", "abcdefgh"} {
		if _, ok := g.ID(bad); ok {
			t.Errorf("ID(%q) was accepted", bad)
		}
	}
}

func TestIssuedMargin(t *testing.T) {
	g := newGen(t, testKey(1))
	i := NewIssued(g, 100)
	i.Start(500)
	for id, want := range map[int64]bool{0: false, 1: true, 500: true, 501: true, 600: true, 601: false, 1_000_000: false} {
		if got := i.Possible(mustCode(t, g, id)); got != want {
			t.Errorf("id %d: Possible = %v, want %v", id, got, want)
		}
	}

	// A link this server has just made works however far the ids have moved.
	i.Saw(10_000)
	i.Saw(700)
	if !i.Possible(mustCode(t, g, 10_100)) || i.Possible(mustCode(t, g, 10_101)) {
		t.Error("the margin didn't move with the highest id")
	}
}

func TestIssuedLetsEverythingThroughBeforeStart(t *testing.T) {
	g := newGen(t, testKey(1))
	i := NewIssued(g, 100)
	if !i.Possible(mustCode(t, g, 1_000_000)) {
		t.Error("a code was refused before the highest id was known")
	}
	// Ids taken while waiting count once it starts.
	i.Saw(5_000)
	i.Start(10)
	if !i.Possible(mustCode(t, g, 5_000)) {
		t.Error("an id taken before Start was forgotten")
	}
}

func TestIssuedRefusesNearlyAllRandomCodes(t *testing.T) {
	i := NewIssued(newGen(t, testKey(1)), 10_000)
	i.Start(20_000)
	passed := 0
	for v := uint64(1); v <= 10_000; v++ {
		if i.Possible(encode(v * 352_161_457 % codeSpace)) {
			passed++
		}
	}
	// About 1 in 117 million should get through.
	if passed > 1 {
		t.Errorf("%d of 10000 made-up codes would reach the database", passed)
	}
}

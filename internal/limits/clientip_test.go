package limits

import (
	"bytes"
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
)

func request(remote string, forwarded ...string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/abc1234", nil)
	r.RemoteAddr = remote
	for _, f := range forwarded {
		r.Header.Add("X-Forwarded-For", f)
	}
	return r
}

func TestClientIP(t *testing.T) {
	const proxy = "10.0.0.5:41000"
	tests := []struct {
		name      string
		hops      int
		remote    string
		forwarded []string
		want      string
	}{
		{"no proxy uses the connection", 0, "203.0.113.9:5000", nil, "203.0.113.9"},
		{"no proxy ignores a faked header", 0, "203.0.113.9:5000", []string{"198.51.100.1"}, "203.0.113.9"},
		{"one proxy takes the last entry", 1, proxy, []string{"203.0.113.9"}, "203.0.113.9"},
		{"one proxy ignores what the client wrote", 1, proxy, []string{"198.51.100.1, 192.0.2.7, 203.0.113.9"}, "203.0.113.9"},
		{"two proxies skip the nearer one", 2, proxy, []string{"198.51.100.1, 203.0.113.9, 10.0.0.9"}, "203.0.113.9"},
		{"entries split over several header lines", 1, proxy, []string{"198.51.100.1", "203.0.113.9"}, "203.0.113.9"},
		{"spaces around entries", 1, proxy, []string{" 198.51.100.1 ,   203.0.113.9  "}, "203.0.113.9"},
		{"IPv6", 1, proxy, []string{"2001:db8::1"}, "2001:db8::1"},
		{"IPv6 with brackets and port", 1, proxy, []string{"[2001:db8::1]:443"}, "2001:db8::1"},
		{"IPv4 with port", 1, proxy, []string{"203.0.113.9:8080"}, "203.0.113.9"},
		{"IPv4-mapped IPv6 is treated as IPv4", 1, proxy, []string{"::ffff:203.0.113.9"}, "203.0.113.9"},
		{"missing header falls back to the connection", 1, proxy, nil, "10.0.0.5"},
		{"too few entries falls back to the connection", 2, proxy, []string{"203.0.113.9"}, "10.0.0.5"},
		{"unreadable entry falls back to the connection", 1, proxy, []string{"203.0.113.9, not-an-ip"}, "10.0.0.5"},
		{"empty entry falls back to the connection", 1, proxy, []string{"203.0.113.9,"}, "10.0.0.5"},
		{"zoned address is refused", 1, proxy, []string{"fe80::1%eth0"}, "10.0.0.5"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := ClientIP(request(tt.remote, tt.forwarded...), tt.hops)
			if got.String() != tt.want {
				t.Errorf("ClientIP = %s, want %s", got, tt.want)
			}
		})
	}
}

// A client can't move to a fresh bucket by changing the header it sends.
func TestFakedHeaderGivesTheSameVisitor(t *testing.T) {
	for hops, remote := range map[int]string{0: "203.0.113.9:5000", 1: "10.0.0.5:41000"} {
		var first string
		for i, fake := range []string{"198.51.100.1", "198.51.100.2", "1.1.1.1, 8.8.8.8", ""} {
			forwarded := fake
			if hops == 1 {
				// What the trusted proxy appends always comes last.
				forwarded += ", 203.0.113.9"
			}
			got := Group(ClientIP(request(remote, forwarded), hops))
			if i == 0 {
				first = got
			} else if got != first {
				t.Errorf("hops=%d: faked %q gave visitor %s, want %s", hops, fake, got, first)
			}
		}
	}
}

func TestGroup(t *testing.T) {
	tests := []struct{ a, b string }{
		{"203.0.113.9", "203.0.113.9"},
		{"2001:db8:1:2::a", "2001:db8:1:2:ffff:ffff:ffff:ffff"},
		{"::ffff:203.0.113.9", "203.0.113.9"},
	}
	for _, tt := range tests {
		if Group(netip.MustParseAddr(tt.a)) != Group(netip.MustParseAddr(tt.b)) {
			t.Errorf("%s and %s should be one visitor", tt.a, tt.b)
		}
	}
	apart := []struct{ a, b string }{
		{"203.0.113.9", "203.0.113.10"},
		{"2001:db8:1:2::a", "2001:db8:1:3::a"},
	}
	for _, tt := range apart {
		if Group(netip.MustParseAddr(tt.a)) == Group(netip.MustParseAddr(tt.b)) {
			t.Errorf("%s and %s should be different visitors", tt.a, tt.b)
		}
	}
}

func TestClientRoundTrip(t *testing.T) {
	if _, ok := Client(context.Background()); ok {
		t.Error("empty context reported a client")
	}
	if _, ok := Client(WithClient(context.Background(), netip.Addr{})); ok {
		t.Error("invalid address reported as a client")
	}
	want := netip.MustParseAddr("203.0.113.9")
	got, ok := Client(WithClient(context.Background(), want))
	if !ok || got != want {
		t.Errorf("Client = %s, %v", got, ok)
	}
}

func TestCreatorHash(t *testing.T) {
	key := bytes.Repeat([]byte{7}, 32)
	ip := netip.MustParseAddr("203.0.113.9")
	h := CreatorHash(key, ip)

	if len(h) != 32 {
		t.Fatalf("hash is %d bytes, want 32", len(h))
	}
	if !bytes.Equal(h, CreatorHash(key, ip)) {
		t.Error("same address and key gave different hashes")
	}
	if bytes.Equal(h, CreatorHash(bytes.Repeat([]byte{8}, 32), ip)) {
		t.Error("a different key gave the same hash")
	}
	if bytes.Equal(h, CreatorHash(key, netip.MustParseAddr("203.0.113.10"))) {
		t.Error("a different address gave the same hash")
	}
	for _, leak := range [][]byte{[]byte("203.0.113.9"), ip.AsSlice()} {
		if bytes.Contains(h, leak) {
			t.Errorf("hash contains the address %v", leak)
		}
	}
	a := CreatorHash(key, netip.MustParseAddr("2001:db8:1:2::a"))
	b := CreatorHash(key, netip.MustParseAddr("2001:db8:1:2::ffff"))
	if !bytes.Equal(a, b) {
		t.Error("two addresses in one IPv6 /64 should hash the same")
	}
}

func TestLoginHash(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	home := netip.MustParseAddr("2001:db8:1:2::1")
	if !bytes.Equal(LoginHash(key, home), LoginHash(key, netip.MustParseAddr("2001:db8:1:2:ffff::9"))) {
		t.Error("two addresses in one /64 gave different hashes")
	}
	if bytes.Equal(LoginHash(key, home), LoginHash(key, netip.MustParseAddr("2001:db8:1:3::1"))) {
		t.Error("two visitors gave the same hash")
	}
	if bytes.Equal(LoginHash(key, home), CreatorHash(key, home)) {
		t.Error("a failed login could be matched to the links the same person made")
	}
}

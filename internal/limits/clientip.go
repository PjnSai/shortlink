// Package limits works out who a request comes from and holds the per-visitor
// rate limits.
package limits

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// MaxProxyHops is the largest TRUST_PROXY_HOPS accepted. Real setups use 0 to 2.
const MaxProxyHops = 5

// ClientIP returns the address of the visitor. With hops = 0 that's the
// address of the connection. Behind proxies, each proxy appends the address
// it was connected from to X-Forwarded-For, so only the last hops entries
// were written by proxies we trust; the entry hops places from the right is
// the visitor. Anything further left was sent by the client and is ignored.
//
// If the header is missing or the entry can't be read, the connection
// address is used. Behind a proxy that's the proxy itself, so those requests
// share one stricter bucket rather than escaping the limits.
func ClientIP(r *http.Request, hops int) netip.Addr {
	if hops > 0 {
		var entries []string
		for _, v := range r.Header.Values("X-Forwarded-For") {
			entries = append(entries, strings.Split(v, ",")...)
		}
		if len(entries) >= hops {
			if addr, ok := parseAddr(entries[len(entries)-hops]); ok {
				return addr
			}
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	addr, _ := parseAddr(host)
	return addr
}

// parseAddr accepts "1.2.3.4", "1.2.3.4:80", "2001:db8::1" and "[2001:db8::1]:80".
func parseAddr(s string) (netip.Addr, bool) {
	s = strings.TrimSpace(s)
	addr, err := netip.ParseAddr(s)
	if err != nil {
		ap, err := netip.ParseAddrPort(s)
		if err != nil {
			return netip.Addr{}, false
		}
		addr = ap.Addr()
	}
	if addr.Zone() != "" {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

// Group is the key used for one visitor: the address itself for IPv4, and
// the /64 for IPv6, because one home or phone is given a whole /64 and could
// otherwise pose as endless new visitors.
func Group(addr netip.Addr) string {
	addr = addr.Unmap()
	if addr.Is6() {
		if p, err := addr.Prefix(64); err == nil {
			return p.String()
		}
	}
	return addr.String()
}

type clientKey struct{}

// WithClient stores the visitor's address for handlers further down.
func WithClient(ctx context.Context, addr netip.Addr) context.Context {
	return context.WithValue(ctx, clientKey{}, addr)
}

// Client returns the address stored by WithClient.
func Client(ctx context.Context) (netip.Addr, bool) {
	addr, ok := ctx.Value(clientKey{}).(netip.Addr)
	return addr, ok && addr.IsValid()
}

// CreatorHash is an HMAC-SHA256 of the visitor's group. A plain hash would
// be no protection: there are only about 4 billion IPv4 addresses, so anyone
// with the database could hash them all and match. Without the key they can't.
func CreatorHash(key []byte, addr netip.Addr) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(Group(addr)))
	return mac.Sum(nil)
}

// LoginHash is CreatorHash for the waits after failed admin logins. The label
// keeps the two apart, so a stored login can't be matched to someone's links.
func LoginHash(key []byte, addr netip.Addr) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte("admin login\x00" + Group(addr)))
	return mac.Sum(nil)
}

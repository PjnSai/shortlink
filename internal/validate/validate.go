// Package validate decides whether a URL may be shortened.
//
// The server never fetches the target, so this isn't an SSRF defence. It
// protects visitors: a short link mustn't secretly point at their router, a
// local service, this site itself, or a blocked domain.
package validate

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/idna"
)

const (
	CodeInvalid    = "invalid_url"
	CodeNotAllowed = "url_not_allowed"
)

// Error is safe to show to the user as it is.
type Error struct {
	Code    string
	Message string
}

func (e *Error) Error() string { return e.Message }

func invalid(msg string) error    { return &Error{Code: CodeInvalid, Message: msg} }
func notAllowed(msg string) error { return &Error{Code: CodeNotAllowed, Message: msg} }

// Target is a URL that passed every check. Host is lowercase ASCII
// (punycode for international names) with no port.
type Target struct {
	URL  string
	Host string
}

// Domains returns the host and every parent domain, so a blocklist entry for
// example.com also covers a.b.example.com. IP addresses are returned as is.
func (t Target) Domains() []string {
	if _, err := netip.ParseAddr(t.Host); err == nil {
		return []string{t.Host}
	}
	var out []string
	for h := t.Host; ; {
		out = append(out, h)
		i := strings.IndexByte(h, '.')
		if i < 0 {
			return out
		}
		h = h[i+1:]
	}
}

type Validator struct {
	maxLength int
	selfHost  string
	blocked   map[string]bool
}

// New builds a validator. selfHost is this service's own host name, and
// blocked lists domains (Unicode or punycode) whose links are refused.
func New(maxLength int, selfHost string, blocked []string) (*Validator, error) {
	self, err := toASCII(strings.TrimSuffix(selfHost, "."))
	if err != nil || self == "" {
		return nil, fmt.Errorf("invalid self host %q", selfHost)
	}
	v := &Validator{maxLength: maxLength, selfHost: self, blocked: make(map[string]bool, len(blocked))}
	for _, d := range blocked {
		ascii, err := toASCII(strings.TrimSuffix(d, "."))
		if err != nil || ascii == "" {
			return nil, fmt.Errorf("invalid blocked domain %q", d)
		}
		v.blocked[ascii] = true
	}
	return v, nil
}

// Hosts that only make sense on a private network.
var privateSuffixes = []string{"localhost", "local", "internal", "home.arpa", "lan"}

// Address ranges that netip doesn't already treat as non-public.
var extraBlockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"), // carrier-grade NAT
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"), // benchmarking
	netip.MustParsePrefix("240.0.0.0/4"),   // reserved, includes broadcast
	netip.MustParsePrefix("::/96"),         // old IPv4-compatible form, e.g. ::127.0.0.1
	netip.MustParsePrefix("64:ff9b::/96"),  // NAT64, can wrap a private IPv4 address
}

// Check decides whether a new link may point at a URL, and returns its cleaned
// up form.
func (v *Validator) Check(raw string) (Target, error) {
	t, err := v.Clean(raw)
	if err != nil {
		return Target{}, err
	}
	for _, d := range t.Domains() {
		if v.blocked[d] {
			return Target{}, notAllowed("Links to this domain can't be shortened.")
		}
	}
	return t, nil
}

// Clean is Check without the domain blocklist. It's only for comparing a URL
// with one that was allowed earlier.
func (v *Validator) Clean(raw string) (Target, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return Target{}, invalid("Enter a link to shorten.")
	}
	if len(raw) > v.maxLength {
		return Target{}, invalid(fmt.Sprintf("Links can be at most %d characters long.", v.maxLength))
	}
	if !utf8.ValidString(raw) {
		return Target{}, invalid("The link contains invalid characters.")
	}
	for _, r := range raw {
		// Format characters include right-to-left overrides, which can make
		// a link display as something it isn't.
		if unicode.IsControl(r) || unicode.IsSpace(r) || unicode.Is(unicode.Cf, r) {
			return Target{}, invalid("The link can't contain spaces or control characters.")
		}
	}

	u, err := url.Parse(raw)
	if err != nil {
		return Target{}, invalid("That doesn't look like a valid link.")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return Target{}, invalid("Only http and https links can be shortened.")
	}
	if u.Opaque != "" || u.Host == "" {
		return Target{}, invalid("The link needs a host, like https://example.com/page.")
	}
	if u.User != nil {
		return Target{}, notAllowed("Links with a username or password in them can't be shortened.")
	}
	if p := u.Port(); p != "" {
		if n, err := strconv.Atoi(p); err != nil || n < 1 || n > 65535 {
			return Target{}, invalid("The port number in the link isn't valid.")
		}
	}

	host, err := v.checkHost(u)
	if err != nil {
		return Target{}, err
	}

	// Store the normalised host, so the stored URL shows what a browser
	// will actually visit (punycode instead of look-alike characters).
	hostPort := host
	if strings.Contains(host, ":") {
		hostPort = "[" + host + "]"
	}
	if p := u.Port(); p != "" {
		hostPort += ":" + p
	}
	u.Host = hostPort
	out := u.String()
	if len(out) > v.maxLength {
		return Target{}, invalid(fmt.Sprintf("Links can be at most %d characters long.", v.maxLength))
	}
	return Target{URL: out, Host: host}, nil
}

func (v *Validator) checkHost(u *url.URL) (string, error) {
	host, err := normaliseHost(u)
	if err != nil {
		return "", err
	}
	if host == v.selfHost {
		return "", notAllowed("Links to this site can't be shortened.")
	}
	return host, nil
}

// normaliseHost returns the host as lowercase ASCII, or a canonical IP
// address, and refuses anything that points at a private network.
func normaliseHost(u *url.URL) (string, error) {
	host := strings.TrimSuffix(u.Hostname(), ".")
	if host == "" {
		return "", invalid("The link needs a host, like https://example.com/page.")
	}

	if strings.HasPrefix(u.Host, "[") {
		addr, err := netip.ParseAddr(host)
		if err != nil || addr.Zone() != "" {
			return "", invalid("The IP address in the link isn't valid.")
		}
		return addr.String(), checkAddr(addr)
	}

	ascii, err := toASCII(host)
	if err != nil {
		return "", invalid("The domain name in the link isn't valid.")
	}

	// Browsers read hosts like 2130706433, 0x7f.1 or 127.1 as IPv4
	// addresses, so they have to be checked as addresses too.
	if endsInNumber(ascii) {
		addr, ok := parseIPv4(ascii)
		if !ok {
			return "", invalid("The IP address in the link isn't valid.")
		}
		return addr.String(), checkAddr(addr)
	}

	if !strings.Contains(ascii, ".") {
		return "", notAllowed("The link needs a full domain name, like example.com.")
	}
	for _, s := range privateSuffixes {
		if ascii == s || strings.HasSuffix(ascii, "."+s) {
			return "", notAllowed("Links to local network addresses can't be shortened.")
		}
	}
	return ascii, nil
}

func checkAddr(addr netip.Addr) error {
	addr = addr.Unmap()
	if !addr.IsGlobalUnicast() || addr.IsPrivate() {
		return notAllowed("Links to private or local IP addresses can't be shortened.")
	}
	for _, p := range extraBlockedPrefixes {
		if p.Contains(addr) {
			return notAllowed("Links to private or local IP addresses can't be shortened.")
		}
	}
	return nil
}

// toASCII lowercases the name, folds look-alike forms such as full-width
// letters, and converts international names to punycode.
func toASCII(host string) (string, error) {
	return idna.Lookup.ToASCII(host)
}

// endsInNumber follows the WHATWG URL standard: if the last label is a
// number, the whole host is treated as an IPv4 address.
func endsInNumber(host string) bool {
	labels := strings.Split(host, ".")
	last := labels[len(labels)-1]
	if last == "" {
		return false
	}
	if isDigits(last) {
		return true
	}
	if strings.HasPrefix(last, "0x") {
		return isHex(last[2:])
	}
	return false
}

// parseIPv4 accepts the same forms browsers do: 1 to 4 parts, each in
// decimal, octal (leading 0) or hex (0x), with the last part filling the
// remaining bytes.
func parseIPv4(host string) (netip.Addr, bool) {
	parts := strings.Split(host, ".")
	if len(parts) > 4 {
		return netip.Addr{}, false
	}
	nums := make([]uint64, len(parts))
	for i, p := range parts {
		n, ok := parseIPv4Number(p)
		if !ok {
			return netip.Addr{}, false
		}
		nums[i] = n
	}

	var ip uint64
	for i, n := range nums[:len(nums)-1] {
		if n > 255 {
			return netip.Addr{}, false
		}
		ip |= n << (8 * (3 - i))
	}
	last := nums[len(nums)-1]
	if last >= 1<<(8*(5-len(nums))) {
		return netip.Addr{}, false
	}
	ip |= last

	var b [8]byte
	binary.BigEndian.PutUint64(b[:], ip)
	return netip.AddrFrom4([4]byte(b[4:])), true
}

func parseIPv4Number(s string) (uint64, bool) {
	base := 10
	switch {
	case strings.HasPrefix(s, "0x"):
		s, base = s[2:], 16
		if s == "" {
			return 0, true
		}
	case len(s) > 1 && s[0] == '0':
		s, base = s[1:], 8
	}
	if s == "" {
		return 0, false
	}
	n, err := strconv.ParseUint(s, base, 64)
	return n, err == nil
}

func isDigits(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return s != ""
}

func isHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

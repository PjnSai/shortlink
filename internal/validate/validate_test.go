package validate

import (
	"errors"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func newValidator(t *testing.T) *Validator {
	t.Helper()
	v, err := New(2048, "sho.rt", []string{"bit.ly", "evil.example", "bücher.example"})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestAccepted(t *testing.T) {
	tests := []struct {
		in       string
		wantURL  string
		wantHost string
	}{
		{"https://example.com", "https://example.com", "example.com"},
		{"http://example.com:8080/a/b?q=1&r=2#frag", "http://example.com:8080/a/b?q=1&r=2#frag", "example.com"},
		{"  https://example.com/padded  ", "https://example.com/padded", "example.com"},
		{"HTTPS://EXAMPLE.COM/Path", "https://example.com/Path", "example.com"},
		{"https://example.com./", "https://example.com/", "example.com"},
		{"https://例え.jp/", "https://xn--r8jz45g.jp/", "xn--r8jz45g.jp"},
		{"https://8.8.8.8/dns", "https://8.8.8.8/dns", "8.8.8.8"},
		{"http://134744072/", "http://8.8.8.8/", "8.8.8.8"},
		{"https://[2001:4860:4860::8888]:443/", "https://[2001:4860:4860::8888]:443/", "2001:4860:4860::8888"},
		{"https://sub.sho.rt.example.com/", "https://sub.sho.rt.example.com/", "sub.sho.rt.example.com"},
		{"https://notbit.ly/", "https://notbit.ly/", "notbit.ly"},
	}
	v := newValidator(t)
	for _, tt := range tests {
		t.Run(tt.in, func(t *testing.T) {
			got, err := v.Check(tt.in)
			if err != nil {
				t.Fatalf("Check: %v", err)
			}
			if got.URL != tt.wantURL || got.Host != tt.wantHost {
				t.Errorf("got %+v, want URL %q host %q", got, tt.wantURL, tt.wantHost)
			}
		})
	}
}

func TestRefused(t *testing.T) {
	long := "https://example.com/" + strings.Repeat("a", 2048)
	tests := []struct {
		name string
		in   string
		code string
	}{
		// Not a usable link at all.
		{"empty", "", CodeInvalid},
		{"spaces only", "   ", CodeInvalid},
		{"no scheme", "example.com", CodeInvalid},
		{"ftp", "ftp://example.com/file", CodeInvalid},
		{"javascript", "javascript:alert(1)", CodeInvalid},
		{"data", "data:text/html,<script>alert(1)</script>", CodeInvalid},
		{"file", "file:///etc/passwd", CodeInvalid},
		{"no host", "http://", CodeInvalid},
		{"opaque", "http:example.com", CodeInvalid},
		{"space inside", "https://exa mple.com/", CodeInvalid},
		{"null byte", "https://example.com/\x00", CodeInvalid},
		{"newline", "https://example.com/a\nb", CodeInvalid},
		{"tab", "https://example.com/a\tb", CodeInvalid},
		{"right-to-left override", "https://example.com/\u202egnp.exe", CodeInvalid},
		{"zero-width space", "https://exa\u200bmple.com/", CodeInvalid},
		{"invalid utf-8", "https://example.com/\xff", CodeInvalid},
		{"too long", long, CodeInvalid},
		{"port too big", "https://example.com:99999/", CodeInvalid},
		{"port zero", "https://example.com:0/", CodeInvalid},
		{"ipv6 zone", "http://[fe80::1%25eth0]/", CodeInvalid},
		{"five-part ip", "http://1.2.3.4.5/", CodeInvalid},
		{"ip too big", "http://4294967296/", CodeInvalid},
		{"underscore in host", "https://exa_mple.com/", CodeInvalid},
		{"bad punycode", "https://xn--zz.com/", CodeInvalid},

		// Credentials in the URL.
		{"user and password", "https://user:pass@example.com/", CodeNotAllowed},
		{"user only", "https://user@example.com/", CodeNotAllowed},
		{"misleading user", "https://paypal.com@evil.example/", CodeNotAllowed},

		// Local names.
		{"localhost", "http://localhost/", CodeNotAllowed},
		{"localhost upper with dot", "http://LOCALHOST./", CodeNotAllowed},
		{"localhost subdomain", "http://app.localhost/", CodeNotAllowed},
		{"mdns", "http://printer.local/", CodeNotAllowed},
		{"internal", "http://db.internal/", CodeNotAllowed},
		{"home.arpa", "http://router.home.arpa/", CodeNotAllowed},
		{"single label", "http://router/", CodeNotAllowed},
		// Browsers decode this to localhost; Go's parser refuses it outright.
		{"percent-encoded localhost", "http://%6c%6fcalhost/", CodeInvalid},

		// Private and special IPv4, in every form a browser accepts.
		{"loopback", "http://127.0.0.1/", CodeNotAllowed},
		{"loopback short", "http://127.1/", CodeNotAllowed},
		{"loopback decimal", "http://2130706433/", CodeNotAllowed},
		{"loopback hex", "http://0x7f000001/", CodeNotAllowed},
		{"loopback hex parts", "http://0x7f.0.0.1/", CodeNotAllowed},
		{"loopback octal", "http://0177.0.0.1/", CodeNotAllowed},
		{"unspecified", "http://0.0.0.0/", CodeNotAllowed},
		{"zero network", "http://0.1.2.3/", CodeNotAllowed},
		{"private 10", "http://10.0.0.1/", CodeNotAllowed},
		{"private 172", "http://172.16.5.4/", CodeNotAllowed},
		{"private 192", "http://192.168.1.1/admin", CodeNotAllowed},
		{"link-local metadata", "http://169.254.169.254/latest/", CodeNotAllowed},
		{"cgnat", "http://100.64.0.1/", CodeNotAllowed},
		{"multicast", "http://224.0.0.1/", CodeNotAllowed},
		{"broadcast", "http://255.255.255.255/", CodeNotAllowed},
		{"reserved", "http://240.0.0.1/", CodeNotAllowed},

		// Private and special IPv6.
		{"ipv6 loopback", "http://[::1]/", CodeNotAllowed},
		{"ipv6 unspecified", "http://[::]/", CodeNotAllowed},
		{"ipv4-mapped loopback", "http://[::ffff:127.0.0.1]/", CodeNotAllowed},
		{"ipv4-mapped private", "http://[::ffff:192.168.0.1]/", CodeNotAllowed},
		{"ipv4-compatible loopback", "http://[::127.0.0.1]/", CodeNotAllowed},
		{"nat64 private", "http://[64:ff9b::a00:1]/", CodeNotAllowed},
		{"unique local", "http://[fd00::1]/", CodeNotAllowed},
		{"link-local", "http://[fe80::1]/", CodeNotAllowed},
		{"multicast v6", "http://[ff02::1]/", CodeNotAllowed},

		// This site and the blocklist.
		{"self", "https://sho.rt/abc1234", CodeNotAllowed},
		{"self upper with port", "http://SHO.RT:8530/", CodeNotAllowed},
		{"blocked", "https://bit.ly/x", CodeNotAllowed},
		{"blocked subdomain", "https://a.b.bit.ly/x", CodeNotAllowed},
		{"blocked full-width letters", "https://ｂｉｔ.ｌｙ/x", CodeNotAllowed},
		{"blocked full-width dot", "https://bit．ly/x", CodeNotAllowed},
		{"blocked unicode entry, punycode input", "https://xn--bcher-kva.example/", CodeNotAllowed},
		{"blocked unicode entry, unicode input", "https://BÜCHER.example/", CodeNotAllowed},
	}
	v := newValidator(t)
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := v.Check(tt.in)
			if err == nil {
				t.Fatalf("Check(%q) accepted it as %+v", tt.in, got)
			}
			var verr *Error
			if !errors.As(err, &verr) {
				t.Fatalf("error %v is not a *validate.Error", err)
			}
			if verr.Code != tt.code {
				t.Errorf("code = %q (%s), want %q", verr.Code, verr.Message, tt.code)
			}
		})
	}
}

// A look-alike domain is a different domain, so it can't be refused here,
// but it must be stored in punycode so the admin can see what it really is
// and block it.
func TestLookAlikeStoredAsPunycode(t *testing.T) {
	v := newValidator(t)
	got, err := v.Check("https://pаypal.com/login") // Cyrillic а
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	if !strings.HasPrefix(got.Host, "xn--") || got.Host == "paypal.com" {
		t.Errorf("host = %q, want a punycode name", got.Host)
	}
	if !strings.Contains(got.URL, got.Host) {
		t.Errorf("URL %q doesn't use the punycode host", got.URL)
	}

	blocked, err := New(2048, "sho.rt", []string{got.Host})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := blocked.Check("https://pаypal.com/other"); err == nil {
		t.Error("blocking the punycode form didn't block the Unicode form")
	}
}

func TestMessagesNeverEchoTheInput(t *testing.T) {
	v := newValidator(t)
	for _, in := range []string{"javascript:alert('x')", "http://<script>.com/", "https://user:hunter2@example.com/"} {
		_, err := v.Check(in)
		if err == nil {
			t.Fatalf("%q was accepted", in)
		}
		if strings.Contains(err.Error(), "alert") || strings.Contains(err.Error(), "script") || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("message for %q repeats the input: %s", in, err)
		}
	}
}

func TestDomains(t *testing.T) {
	got := Target{Host: "a.b.example.com"}.Domains()
	want := []string{"a.b.example.com", "b.example.com", "example.com", "com"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Domains() = %v, want %v", got, want)
	}
	if got := (Target{Host: "8.8.8.8"}).Domains(); !reflect.DeepEqual(got, []string{"8.8.8.8"}) {
		t.Errorf("IP Domains() = %v", got)
	}
}

func TestNewRejectsBadSettings(t *testing.T) {
	if _, err := New(2048, "", nil); err == nil {
		t.Error("empty self host was accepted")
	}
	if _, err := New(2048, "sho.rt", []string{"exa_mple.com"}); err == nil {
		t.Error("invalid blocked domain was accepted")
	}
}

func TestParseBlocklist(t *testing.T) {
	in := "# comment\n\n  Bit.LY  \nbücher.example\nexample.org.\n"
	got, err := parseBlocklist(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"bit.ly", "xn--bcher-kva.example", "example.org"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}

	for _, bad := range []string{"https://bit.ly/\n", "exa_mple.com\n", "bit.ly/path\n"} {
		_, err := parseBlocklist(strings.NewReader("ok.example\n" + bad))
		if err == nil || !strings.Contains(err.Error(), "line 2") {
			t.Errorf("%q: error = %v, want one naming line 2", bad, err)
		}
	}
}

func TestShippedBlocklistLoads(t *testing.T) {
	path := filepath.Join("..", "..", "config", "blocked-domains.txt")
	domains, err := LoadBlocklist(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(domains) == 0 {
		t.Error("shipped blocklist is empty")
	}
	if _, err := New(2048, "sho.rt", domains); err != nil {
		t.Errorf("shipped blocklist isn't usable: %v", err)
	}
	if _, err := LoadBlocklist(filepath.Join(t.TempDir(), "missing.txt")); err == nil {
		t.Error("missing file gave no error")
	}
}

// Clean is only for finding a link again, so it has to give the same URL as
// Check and still refuse everything but the blocklist.
func TestCleanOnlySkipsTheBlocklist(t *testing.T) {
	v, err := New(2048, "sho.rt", []string{"blocked.example"})
	if err != nil {
		t.Fatal(err)
	}
	const raw = " https://WWW.Blocked.example/a?b=c "
	if _, err := v.Check(raw); err == nil {
		t.Error("Check let a blocked domain through")
	}
	if got, err := v.Clean(raw); err != nil || got.URL != "https://www.blocked.example/a?b=c" {
		t.Errorf("Clean = %+v, %v", got, err)
	}
	checked, err := v.Check("https://Example.com/x")
	if err != nil {
		t.Fatal(err)
	}
	if cleaned, err := v.Clean("https://Example.com/x"); err != nil || cleaned != checked {
		t.Errorf("Clean = %+v, Check = %+v", cleaned, checked)
	}
	for _, bad := range []string{"", "javascript:alert(1)", "http://192.168.1.1/", "http://localhost/", "https://sho.rt/abc1234", "https://a:b@example.com/"} {
		if _, err := v.Clean(bad); err == nil {
			t.Errorf("Clean accepted %q", bad)
		}
	}
}

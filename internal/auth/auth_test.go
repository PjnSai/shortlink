package auth

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"

	"github.com/PjnSai/shortlink/internal/config"
)

const phrase = "a long phrase for tests"

func testLimits() config.AdminLimits {
	return config.AdminLimits{
		Argon2MemoryKiB: config.MinArgon2MemoryKiB,
		Argon2Passes:    config.MinArgon2Passes,
		Argon2Lanes:     1,
		WaitSteps: []config.WaitStep{
			{Wrong: 5, Wait: 15 * time.Minute}, {Wrong: 3, Wait: 30 * time.Minute}, {Wrong: 3, Wait: time.Hour},
			{Wrong: 3, Wait: 2 * time.Hour}, {Wrong: 2, Wait: 4 * time.Hour}, {Wrong: 1, Wait: 8 * time.Hour},
			{Wrong: 1, Wait: 16 * time.Hour}, {Wrong: 1, Wait: 24 * time.Hour},
		},
		BlockAfter:       50,
		BlockFor:         720 * time.Hour,
		VisitorRetention: 168 * time.Hour,
	}
}

func TestPasswordHash(t *testing.T) {
	hash, err := HashPassword(phrase, testLimits())
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(hash, "$argon2id$v=19$m=19456,t=2,p=1$") || strings.Contains(hash, phrase) {
		t.Errorf("hash = %s", hash)
	}
	if ok, err := VerifyPassword(phrase, hash); err != nil || !ok {
		t.Errorf("right password: %v, %v", ok, err)
	}
	for _, wrong := range []string{"", "A long phrase for tests", phrase + " "} {
		if ok, err := VerifyPassword(wrong, hash); err != nil || ok {
			t.Errorf("%q: %v, %v", wrong, ok, err)
		}
	}
	if again, _ := HashPassword(phrase, testLimits()); again == hash {
		t.Error("the same password hashed to the same value twice, so there's no salt")
	}
	// Made with the reference C library, not this code.
	const elsewhere = "$argon2id$v=19$m=19456,t=2,p=1$c2l4dGVlbiBieXRlIHNsdA$Z8+GCpsp4i3ra6cK7OfyqkepJfN6dHGna/fhu23rCzw"
	if ok, err := VerifyPassword(phrase, elsewhere); err != nil || !ok {
		t.Errorf("a hash from another implementation: %v, %v", ok, err)
	}
}

func TestDamagedHashIsAnError(t *testing.T) {
	good, err := HashPassword(phrase, testLimits())
	if err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string]string{
		"empty":         "",
		"plain text":    phrase,
		"other type":    strings.Replace(good, "argon2id", "argon2i", 1),
		"other version": strings.Replace(good, "v=19", "v=16", 1),
		"no passes":     strings.Replace(good, "t=2", "t=0", 1),
		"no lanes":      strings.Replace(good, "p=1", "p=0", 1),
		"cut short":     good[:len(good)-4],
	} {
		if ok, err := VerifyPassword(phrase, bad); err == nil || ok {
			t.Errorf("%s: %v, %v", name, ok, err)
		}
	}
}

func TestPasswordLength(t *testing.T) {
	for password, want := range map[string]bool{
		strings.Repeat("a", 14):  false,
		strings.Repeat("a", 15):  true,
		strings.Repeat("a", 128): true,
		strings.Repeat("a", 129): false,
		// Counted in characters, not bytes.
		strings.Repeat("é", 14):  false,
		strings.Repeat("é", 15):  true,
		"fifteen chars \xff\xff": false,
	} {
		if err := CheckPasswordLength(password); (err == nil) != want {
			t.Errorf("%q: %v", password, err)
		}
	}
}

func leakServer(t *testing.T, handler http.HandlerFunc) *LeakChecker {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	c := NewLeakChecker()
	c.url = srv.URL + "/range/"
	return c
}

func TestLeakedPassword(t *testing.T) {
	// SHA-1 of "password" is 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8.
	const rest = "1E4C9B93F3F0682250B6CF8331B7EE68FD8"
	other := strings.Repeat("0", 35)
	reply := ""
	var asked string
	c := leakServer(t, func(w http.ResponseWriter, r *http.Request) {
		asked = r.URL.String()
		if r.Header.Get("Add-Padding") != "true" {
			t.Error("padding wasn't asked for")
		}
		_, _ = fmt.Fprint(w, reply)
	})
	for _, tt := range []struct {
		name, reply string
		want        bool
	}{
		{"listed", other + ":2\r\n" + rest + ":9545824\r\n", true},
		{"not listed", other + ":2\r\n", false},
		{"padding line", rest + ":0\r\n" + other + ":2", false},
	} {
		reply = tt.reply
		if got, err := c.Leaked(context.Background(), "password"); err != nil || got != tt.want {
			t.Errorf("%s: %v, %v", tt.name, got, err)
		}
		if asked != "/range/5BAA6" {
			t.Fatalf("sent %q, want only the first 5 characters of the hash", asked)
		}
	}
}

// Anything but a proper answer has to stop the command, not pass as "not leaked".
func TestLeakCheckFailsClosed(t *testing.T) {
	for name, handler := range map[string]http.HandlerFunc{
		"server error": func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = fmt.Fprint(w, strings.Repeat("0", 35)+":2")
		},
		"empty reply": func(http.ResponseWriter, *http.Request) {},
		"a web page":  func(w http.ResponseWriter, _ *http.Request) { _, _ = fmt.Fprint(w, "<html>Log in to the Wi-Fi</html>") },
		"redirect":    func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/elsewhere", http.StatusFound) },
	} {
		if _, err := leakServer(t, handler).Leaked(context.Background(), phrase); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := NewLeakChecker().Leaked(ctx, phrase); err == nil {
		t.Error("unreachable: no error")
	}
}

func TestCheckCode(t *testing.T) {
	// The seed and codes are from RFC 6238, appendix B, cut to 6 digits.
	const seed = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	for unix, code := range map[int64]string{59: "287082", 1111111109: "081804", 2000000000: "279037"} {
		step := unix / 30
		at := func(steps int64) time.Time { return time.Unix((step+steps)*30, 0) }
		for _, near := range []int64{-1, 0, 1} {
			if got := CheckCode(seed, code, at(near)); got != step {
				t.Errorf("%s, clock %d steps out: step %d, want %d", code, near, got, step)
			}
		}
		for _, far := range []int64{-2, 2} {
			if got := CheckCode(seed, code, at(far)); got != 0 {
				t.Errorf("%s was accepted %d steps out", code, far)
			}
		}
	}
	for _, bad := range []string{"", "28708", "2870820", "28708a", " 287082", "287 082", "\u0662\u0668\u0667\u0660\u0668\u0662"} {
		if got := CheckCode(seed, bad, time.Unix(59, 0)); got != 0 {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func TestNewTOTP(t *testing.T) {
	secret, uri, err := NewTOTP("owner")
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(uri)
	if err != nil || u.Scheme != "otpauth" || u.Host != "totp" || u.Path != "/shortlink:owner" || u.Query().Get("secret") != secret {
		t.Errorf("uri = %s, %v", uri, err)
	}
	if len(secret) != 32 {
		t.Errorf("secret is %d base32 characters, want 32 (160 bits)", len(secret))
	}
	if again, _, _ := NewTOTP("owner"); again == secret {
		t.Error("two secrets are the same")
	}
	// What an authenticator app would show.
	now := time.Now()
	code, err := totp.GenerateCode(secret, now)
	if err != nil || CheckCode(secret, code, now) == 0 {
		t.Errorf("code %q wasn't accepted, %v", code, err)
	}
}

func testKeys(t *testing.T, b byte) *Keys {
	t.Helper()
	k, err := NewKeys(bytes.Repeat([]byte{b}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestSealedSecret(t *testing.T) {
	k := testKeys(t, 1)
	const plain = "GEZDGNBVGY3TQOJQ"
	sealed := k.SealSecret("owner", plain)
	if bytes.Contains(sealed, []byte(plain)) {
		t.Error("stored in plain text")
	}
	if got, err := k.OpenSecret("owner", sealed); err != nil || got != plain {
		t.Errorf("opened as %q, %v", got, err)
	}
	if bytes.Equal(sealed, k.SealSecret("owner", plain)) {
		t.Error("sealing twice gave the same bytes, so the nonce isn't random")
	}
	edited := bytes.Clone(sealed)
	edited[len(edited)-1] ^= 1
	for name, open := range map[string]func() (string, error){
		"another ADMIN_KEY": func() (string, error) { return testKeys(t, 2).OpenSecret("owner", sealed) },
		"another account":   func() (string, error) { return k.OpenSecret("other", sealed) },
		"edited":            func() (string, error) { return k.OpenSecret("owner", edited) },
		"empty":             func() (string, error) { return k.OpenSecret("owner", nil) },
	} {
		if _, err := open(); !errors.Is(err, ErrWrongKey) {
			t.Errorf("%s: %v, want ErrWrongKey", name, err)
		}
	}
}

func TestSessionTokens(t *testing.T) {
	k := testKeys(t, 1)
	seen := map[string]bool{}
	for range 100 {
		token, hash, err := k.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		if raw, err := base64.RawURLEncoding.DecodeString(token); err != nil || len(raw) != 32 || bytes.Contains(hash, raw[:8]) {
			t.Fatalf("token %q, hash %x", token, hash)
		}
		if seen[token] {
			t.Fatal("a token was repeated")
		}
		seen[token] = true
		if got, ok := k.SessionHash(token); !ok || !bytes.Equal(got, hash) {
			t.Fatal("the hash of a token doesn't match the one it was made with")
		}
		if other, _ := testKeys(t, 2).SessionHash(token); bytes.Equal(other, hash) {
			t.Fatal("the hash doesn't depend on ADMIN_KEY")
		}
	}
	good := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	for _, bad := range []string{"", "x", good + "A", good[:42], good[:42] + "=", good[:42] + "B"} {
		if _, ok := k.SessionHash(bad); ok {
			t.Errorf("%q was accepted", bad)
		}
	}
}

func TestWaitSteps(t *testing.T) {
	l := testLimits()
	// Straight from the approved list: 5, 3, 3, 3, 2, 1, 1, 1, then every one.
	want := map[int]time.Duration{
		5: 15 * time.Minute, 8: 30 * time.Minute, 11: time.Hour, 14: 2 * time.Hour,
		16: 4 * time.Hour, 17: 8 * time.Hour, 18: 16 * time.Hour,
	}
	for fails := 1; fails < 60; fails++ {
		expect := want[fails]
		if fails >= 19 {
			expect = 24 * time.Hour
		}
		if got := WaitAfter(l.WaitSteps, fails); got != expect {
			t.Errorf("after %d wrong: %v, want %v", fails, got, expect)
		}
	}
}

func TestVisitorIsBlockedAtTheLimit(t *testing.T) {
	l := testLimits()
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	var v Visitor
	for range 49 {
		now = v.MayTryAt(now)
		v = v.Failed(l, now)
	}
	if v.Blocked {
		t.Fatal("blocked after 49")
	}
	now = v.MayTryAt(now)
	v = v.Failed(l, now)
	if !v.Blocked || !v.MayTryAt(now).Equal(now.Add(30*24*time.Hour)) {
		t.Fatalf("after 50: %+v", v)
	}
	// A block outlasts the time waits are kept, and then starts afresh.
	if late := now.Add(29 * 24 * time.Hour); !v.Current(l, late).Blocked {
		t.Error("forgotten before the block ended")
	}
	if ended := now.Add(30 * 24 * time.Hour); v.Current(l, ended).Fails != 0 {
		t.Error("still counted after the block ended")
	}
}

func TestOldFailuresAreForgotten(t *testing.T) {
	l := testLimits()
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	v := Visitor{}.Failed(l, now)
	if v.Current(l, now.Add(168*time.Hour-time.Second)).Fails != 1 || v.Current(l, now.Add(168*time.Hour)).Fails != 0 {
		t.Error("want it kept for exactly 7 days")
	}
}

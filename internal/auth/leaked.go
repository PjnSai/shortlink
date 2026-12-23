package auth

import (
	"bufio"
	"context"
	"crypto/sha1" //nolint:gosec // the Pwned Passwords service is looked up by SHA-1; nothing is stored with it
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const (
	leakedURL     = "https://api.pwnedpasswords.com/range/"
	leakedTimeout = 10 * time.Second
	// A padded reply is about 50 KB.
	leakedMaxBytes = 1 << 20
)

// LeakChecker asks Pwned Passwords whether a password is in a known leak.
// Only the first 5 characters of its SHA-1 are sent, which about a thousand
// leaked passwords share, so the service can't tell which one was meant.
type LeakChecker struct {
	client *http.Client
	url    string
}

func NewLeakChecker() *LeakChecker {
	return &LeakChecker{
		client: &http.Client{
			Timeout: leakedTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return errors.New("unexpected redirect")
			},
		},
		url: leakedURL,
	}
}

func (c *LeakChecker) Leaked(ctx context.Context, password string) (bool, error) {
	sum := sha1.Sum([]byte(password)) //nolint:gosec // see the import
	digest := strings.ToUpper(hex.EncodeToString(sum[:]))
	prefix, suffix := digest[:5], digest[5:]

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.url+prefix, nil)
	if err != nil {
		return false, err
	}
	// Padding hides the size of the reply from anyone watching the connection.
	req.Header.Set("Add-Padding", "true")
	req.Header.Set("User-Agent", "shortlink-admin")
	resp, err := c.client.Do(req)
	if err != nil {
		return false, fmt.Errorf("asking Pwned Passwords: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("asking Pwned Passwords: status %d", resp.StatusCode)
	}

	found, lines := false, 0
	scanner := bufio.NewScanner(io.LimitReader(resp.Body, leakedMaxBytes))
	for scanner.Scan() {
		hash, count, ok := strings.Cut(strings.TrimSpace(scanner.Text()), ":")
		if !ok || len(hash) != len(suffix) {
			return false, errors.New("asking Pwned Passwords: the reply isn't in the expected format")
		}
		lines++
		// Padding lines have a count of 0.
		if strings.EqualFold(hash, suffix) && count != "0" {
			found = true
		}
	}
	if err := scanner.Err(); err != nil {
		return false, fmt.Errorf("asking Pwned Passwords: %w", err)
	}
	if lines == 0 {
		return false, errors.New("asking Pwned Passwords: the reply was empty")
	}
	return found, nil
}

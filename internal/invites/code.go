// Package invites makes and reads invite codes, and knows whether one is
// needed to create a link.
package invites

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"strings"
	"unicode"
)

// 15 random bytes are exactly 24 base32 characters, with no padding. That's
// 120 bits, far too many to guess, so a fast hash is enough for storage.
const (
	codeBytes  = 15
	codeLength = 24
)

// Limits on a new code. MaxLabel is the CHECK constraint on the label.
const (
	MaxUses  = 1_000_000
	MaxDays  = 365
	MaxLabel = 100
)

// NewCode returns a code to hand out, in groups of four, and the hash to
// store. The code itself can't be recovered later.
func NewCode() (code string, hash []byte, err error) {
	b := make([]byte, codeBytes)
	if _, err := rand.Read(b); err != nil {
		return "", nil, err
	}
	raw := base32.StdEncoding.EncodeToString(b)
	var groups []string
	for i := 0; i < len(raw); i += 4 {
		groups = append(groups, raw[i:i+4])
	}
	sum := sha256.Sum256([]byte(raw))
	return strings.Join(groups, "-"), sum[:], nil
}

// Hash turns a typed code into the stored form. Capitals, spaces and dashes
// don't matter. It returns false for anything that can't be a code, so those
// never reach the database.
func Hash(typed string) ([]byte, bool) {
	raw := strings.Map(func(r rune) rune {
		switch {
		case unicode.IsSpace(r) || unicode.Is(unicode.Dash, r):
			return -1
		case r >= 'a' && r <= 'z':
			return r - 'a' + 'A'
		}
		return r
	}, typed)
	if len(raw) != codeLength {
		return nil, false
	}
	if _, err := base32.StdEncoding.DecodeString(raw); err != nil {
		return nil, false
	}
	sum := sha256.Sum256([]byte(raw))
	return sum[:], true
}

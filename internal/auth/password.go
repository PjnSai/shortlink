// Package auth holds the admin login's building blocks: password hashing,
// one-time codes, session tokens and the waits after wrong tries.
package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"

	"github.com/PjnSai/shortlink/internal/config"
)

// Password lengths in characters. NIST SP 800-63B asks for at least 15 and
// for no rules about which characters.
const (
	MinPasswordLength = 15
	MaxPasswordLength = 128
)

const (
	saltLength = 16
	hashLength = 32
)

var errBadHash = errors.New("stored password hash can't be read")

// CheckPasswordLength is for choosing a password, not for logging in.
func CheckPasswordLength(password string) error {
	n := utf8.RuneCountInString(password)
	switch {
	case !utf8.ValidString(password):
		return errors.New("the password has characters that can't be read")
	case n < MinPasswordLength:
		return fmt.Errorf("the password must be at least %d characters", MinPasswordLength)
	case n > MaxPasswordLength:
		return fmt.Errorf("the password can be at most %d characters", MaxPasswordLength)
	}
	return nil
}

// HashPassword returns an Argon2id hash with its settings and salt in the
// usual $argon2id$ format, so the settings can change without breaking it.
func HashPassword(password string, l config.AdminLimits) (string, error) {
	salt := make([]byte, saltLength)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	sum := argon2.IDKey([]byte(password), salt, l.Argon2Passes, l.Argon2MemoryKiB, l.Argon2Lanes, hashLength)
	b64 := base64.RawStdEncoding
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s", argon2.Version,
		l.Argon2MemoryKiB, l.Argon2Passes, l.Argon2Lanes, b64.EncodeToString(salt), b64.EncodeToString(sum)), nil
}

// VerifyPassword reports whether the password matches a hash from
// HashPassword. An error means the hash itself is damaged.
func VerifyPassword(password, stored string) (bool, error) {
	parts := strings.Split(stored, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" {
		return false, errBadHash
	}
	var version int
	var memory, passes uint32
	var lanes uint8
	if _, err := fmt.Sscanf(parts[2], "v=%d", &version); err != nil || version != argon2.Version {
		return false, errBadHash
	}
	if _, err := fmt.Sscanf(parts[3], "m=%d,t=%d,p=%d", &memory, &passes, &lanes); err != nil || passes < 1 || lanes < 1 {
		return false, errBadHash
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil {
		return false, errBadHash
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[5])
	if err != nil || len(want) != hashLength {
		return false, errBadHash
	}
	got := argon2.IDKey([]byte(password), salt, passes, memory, lanes, hashLength)
	return subtle.ConstantTimeCompare(got, want) == 1, nil
}

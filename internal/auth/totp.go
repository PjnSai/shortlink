package auth

import (
	"time"

	"github.com/pquerna/otp"
	"github.com/pquerna/otp/hotp"
	"github.com/pquerna/otp/totp"
)

const (
	issuer      = "shortlink"
	codePeriod  = 30 // seconds
	secretBytes = 20
)

// NewTOTP makes a secret for an authenticator app. The secret is base32, for
// typing in by hand, and the URI holds the same secret for apps that take one.
func NewTOTP(username string) (secret, uri string, err error) {
	key, err := totp.Generate(totp.GenerateOpts{
		Issuer:      issuer,
		AccountName: username,
		Period:      codePeriod,
		SecretSize:  secretBytes,
		Digits:      otp.DigitsSix,
		Algorithm:   otp.AlgorithmSHA1, // the only one every app supports
	})
	if err != nil {
		return "", "", err
	}
	return key.Secret(), key.URL(), nil
}

// CheckCode returns the 30-second step a code belongs to, allowing one step
// either side of now for a clock that's a little out. It returns 0 if the
// code is wrong. The caller has to refuse a step that was used before.
//
// Each step is checked on its own because totp.Validate doesn't say which
// one matched.
func CheckCode(secret, code string, now time.Time) int64 {
	if !sixDigits(code) {
		return 0
	}
	opts := hotp.ValidateOpts{Digits: otp.DigitsSix, Algorithm: otp.AlgorithmSHA1}
	current := now.Unix() / codePeriod
	var matched int64
	for step := current - 1; step <= current+1; step++ {
		if ok, err := hotp.ValidateCustom(code, uint64(step), secret, opts); err == nil && ok { //nolint:gosec // the time is never before 1970
			matched = step
		}
	}
	return matched
}

func sixDigits(s string) bool {
	if len(s) != 6 {
		return false
	}
	for _, c := range []byte(s) {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

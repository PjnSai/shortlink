package auth

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
)

// ErrWrongKey means the 2FA secret can't be decrypted: ADMIN_KEY has changed
// since it was saved, or the row was edited.
var ErrWrongKey = errors.New("the 2FA secret can't be decrypted with this ADMIN_KEY")

// Keys are the two keys made from ADMIN_KEY, so neither use can weaken the
// other.
type Keys struct {
	secrets cipher.AEAD
	session []byte
}

func NewKeys(adminKey []byte) (*Keys, error) {
	secretKey, err := hkdf.Key(sha256.New, adminKey, nil, "shortlink admin totp secret v1", 32)
	if err != nil {
		return nil, err
	}
	sessionKey, err := hkdf.Key(sha256.New, adminKey, nil, "shortlink admin session v1", 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(secretKey)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCMWithRandomNonce(block)
	if err != nil {
		return nil, err
	}
	return &Keys{secrets: aead, session: sessionKey}, nil
}

// SealSecret encrypts a 2FA secret. The username is bound to it, so it can't
// be moved to another account.
func (k *Keys) SealSecret(username, secret string) []byte {
	return k.secrets.Seal(nil, nil, []byte(secret), []byte(username)) //nolint:gosec // this cipher makes its own random nonce
}

func (k *Keys) OpenSecret(username string, sealed []byte) (string, error) {
	secret, err := k.secrets.Open(nil, nil, sealed, []byte(username))
	if err != nil {
		return "", ErrWrongKey
	}
	return string(secret), nil
}

// NewSession returns a random 256-bit token for the cookie and the hash to
// store.
func (k *Keys) NewSession() (token string, hash []byte, err error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", nil, err
	}
	token = base64.RawURLEncoding.EncodeToString(b)
	hash, _ = k.SessionHash(token)
	return token, hash, nil
}

// SessionHash returns the stored form of a token. It's keyed, so someone who
// can write to the database but doesn't have ADMIN_KEY can't add a session
// that works. ok is false for anything NewSession can't have made.
func (k *Keys) SessionHash(token string) (hash []byte, ok bool) {
	b, err := base64.RawURLEncoding.Strict().DecodeString(token)
	if err != nil || len(b) != 32 {
		return nil, false
	}
	mac := hmac.New(sha256.New, k.session)
	_, _ = mac.Write(b)
	return mac.Sum(nil), true
}

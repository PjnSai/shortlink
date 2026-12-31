// Package codegen turns sequential link ids into short codes that look random.
//
// The id goes through a keyed Feistel permutation over 42 bits and the result
// is written as 7 base62 characters. A permutation never maps two ids to the
// same value, so codes can't collide, and without the key the codes can't be
// walked in order.
package codegen

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"strings"
)

const (
	Length   = 7
	alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

	halfBits = 21
	halfMask = 1<<halfBits - 1
	// MaxID is the largest id the permutation accepts. The links sequence
	// stops at the same value.
	MaxID  = 1<<(2*halfBits) - 1
	rounds = 4

	// 62^7. Smaller than 2^42, so some permuted values don't fit in 7
	// characters and get permuted again.
	codeSpace = 3_521_614_606_208

	// MinKeyLength matches the SHA-256 output size.
	MinKeyLength = 32
)

var (
	ErrReserved   = errors.New("code is reserved")
	ErrOutOfRange = errors.New("id is out of range")
)

// Seven-letter paths the server uses itself. Checked without case so a code
// like "Privacy" can't be mistaken for the real page either.
var defaultReserved = []string{"healthz", "metrics", "privacy"}

type Generator struct {
	key []byte
	// tokenKey is derived from key, so making manage tokens can't weaken the
	// codes or the other way round.
	tokenKey []byte
	reserved map[string]bool
}

func New(key []byte) (*Generator, error) {
	if len(key) < MinKeyLength {
		return nil, fmt.Errorf("key must be at least %d bytes", MinKeyLength)
	}
	tokenKey, err := hkdf.Key(sha256.New, key, nil, "shortlink manage token v1", 32)
	if err != nil {
		return nil, err
	}
	g := &Generator{
		key:      append([]byte(nil), key...),
		tokenKey: tokenKey,
		reserved: make(map[string]bool, len(defaultReserved)),
	}
	for _, code := range defaultReserved {
		g.reserved[code] = true
	}
	return g, nil
}

// Code returns the short code for an id. It returns ErrReserved when the code
// clashes with a fixed route; the caller should move on to the next id.
func (g *Generator) Code(id int64) (string, error) {
	if id < 0 || id > MaxID {
		return "", ErrOutOfRange
	}
	v := uint64(id) //nolint:gosec // checked to be in range above

	// Cycle walking: keep permuting until the value fits in 7 characters.
	// It always ends, because the cycle that contains v also contains the
	// original id, which is in range.
	h := hmac.New(sha256.New, g.key)
	v = permute(h, v)
	for v >= codeSpace {
		v = permute(h, v)
	}

	code := encode(v)
	if g.reserved[strings.ToLower(code)] {
		return "", ErrReserved
	}
	return code, nil
}

// ID is the reverse of Code. Any well-formed code gives some id, whether or
// not that id was ever used.
func (g *Generator) ID(code string) (int64, bool) {
	if !Valid(code) {
		return 0, false
	}
	var v uint64
	for i := range len(code) {
		v = v*62 + uint64(strings.IndexByte(alphabet, code[i])) //nolint:gosec // Valid checked every character
	}

	// The same cycle walk as Code, backwards.
	h := hmac.New(sha256.New, g.key)
	v = unpermute(h, v)
	for v >= codeSpace {
		v = unpermute(h, v)
	}
	return int64(v), true //nolint:gosec // below codeSpace
}

func permute(h hash.Hash, v uint64) uint64 {
	left := v >> halfBits
	right := v & halfMask
	for round := byte(0); round < rounds; round++ {
		left, right = right, left^roundValue(h, round, right)
	}
	return left<<halfBits | right
}

func unpermute(h hash.Hash, v uint64) uint64 {
	left := v >> halfBits
	right := v & halfMask
	for round := rounds - 1; round >= 0; round-- {
		left, right = right^roundValue(h, byte(round), left), left
	}
	return left<<halfBits | right
}

func roundValue(h hash.Hash, round byte, half uint64) uint64 {
	var in [9]byte
	in[0] = round
	binary.BigEndian.PutUint64(in[1:], half)

	var sum [sha256.Size]byte
	h.Reset()
	_, _ = h.Write(in[:])
	return binary.BigEndian.Uint64(h.Sum(sum[:0])[:8]) & halfMask
}

func encode(v uint64) string {
	var out [Length]byte
	for i := Length - 1; i >= 0; i-- {
		out[i] = alphabet[v%62]
		v /= 62
	}
	return string(out[:])
}

// Valid reports whether s has the shape of a code. Redirects check this
// before going anywhere near the database.
func Valid(s string) bool {
	if len(s) != Length {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') {
			return false
		}
	}
	return true
}

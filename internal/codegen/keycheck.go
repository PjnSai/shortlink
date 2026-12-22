package codegen

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"sync"
	"time"

	"golang.org/x/sync/singleflight"
)

// ErrKeyMismatch means the newest stored codes weren't made with this key.
var ErrKeyMismatch = errors.New("stored codes don't match CODEGEN_KEY")

// KeyRecords is where the key's fingerprint is kept.
type KeyRecords interface {
	CodegenKey(ctx context.Context) (fingerprint string, mixed, ok bool, err error)
	SaveCodegenKey(ctx context.Context, fingerprint string, mixed bool) error
}

// StoredCodes goes through every stored link, oldest first.
type StoredCodes interface {
	EachCode(ctx context.Context, fn func(id int64, code string)) error
}

// KeyCheck makes sure the server has the key that stored codes were made
// with. New links wait for it, because links made with a wrong key can't be
// told apart from made-up codes later.
//
// The first check reads every code and saves a fingerprint of the key. After
// that it only compares fingerprints.
type KeyCheck struct {
	gen     *Generator
	records KeyRecords
	codes   StoredCodes
	timeout time.Duration
	flight  singleflight.Group

	mu    sync.Mutex
	done  bool
	err   error
	mixed bool
}

func NewKeyCheck(g *Generator, records KeyRecords, codes StoredCodes, timeout time.Duration) *KeyCheck {
	return &KeyCheck{gen: g, records: records, codes: codes, timeout: timeout}
}

// Confirm returns nil once the key is known to be right, and ErrKeyMismatch
// if it's wrong. Any other error means it couldn't be checked yet; the next
// call tries again.
func (k *KeyCheck) Confirm(ctx context.Context) error {
	if done, err := k.result(); done {
		return err
	}
	// Shared, and carries on if one caller leaves.
	ch := k.flight.DoChan("key", func() (any, error) {
		if done, err := k.result(); done {
			return nil, err
		}
		ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), k.timeout)
		defer cancel()
		mixed, err := k.check(ctx)
		if err == nil || errors.Is(err, ErrKeyMismatch) {
			k.mu.Lock()
			defer k.mu.Unlock()
			k.done, k.err, k.mixed = true, err, mixed
		}
		return nil, err
	})
	select {
	case res := <-ch:
		return res.Err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Mixed reports whether some older links were made with another key. Only
// meaningful after Confirm returns nil.
func (k *KeyCheck) Mixed() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.mixed
}

func (k *KeyCheck) result() (done bool, err error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.done, k.err
}

func (k *KeyCheck) check(ctx context.Context) (mixed bool, err error) {
	want := k.gen.Fingerprint()
	saved, mixed, ok, err := k.records.CodegenKey(ctx)
	if err != nil {
		return false, err
	}
	if !ok {
		newestMatches := true
		foundOther := false
		err := k.codes.EachCode(ctx, func(id int64, code string) {
			got, err := k.gen.Code(id)
			newestMatches = err == nil && got == code
			foundOther = foundOther || !newestMatches
		})
		if err != nil {
			return false, err
		}
		if !newestMatches {
			return false, ErrKeyMismatch
		}
		if err := k.records.SaveCodegenKey(ctx, want, foundOther); err != nil {
			return false, err
		}
		// Read back, in case another server saved one first.
		if saved, mixed, _, err = k.records.CodegenKey(ctx); err != nil {
			return false, err
		}
	}
	if !hmac.Equal([]byte(saved), []byte(want)) {
		return false, ErrKeyMismatch
	}
	return mixed, nil
}

// Fingerprint identifies the key without giving anything away about it.
func (g *Generator) Fingerprint() string {
	h := hmac.New(sha256.New, g.key)
	_, _ = h.Write([]byte("shortlink codegen key fingerprint"))
	return hex.EncodeToString(h.Sum(nil))
}

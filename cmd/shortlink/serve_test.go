package main

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/PjnSai/shortlink/internal/codegen"
)

type fakeKeys struct {
	errs  []error // one per call, then nil
	mixed bool
}

func (f *fakeKeys) Confirm(context.Context) error {
	if len(f.errs) == 0 {
		return nil
	}
	err := f.errs[0]
	f.errs = f.errs[1:]
	return err
}

func (f *fakeKeys) Mixed() bool { return f.mixed }

type fakeIDs int64

func (f fakeIDs) HighestID(context.Context) (int64, error) { return int64(f), nil }

func TestStartIssuedCheck(t *testing.T) {
	gen, err := codegen.New(bytes.Repeat([]byte{7}, codegen.MinKeyLength))
	if err != nil {
		t.Fatal(err)
	}
	neverIssued, err := gen.Code(1_000_000)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name    string
		keys    *fakeKeys
		wantOn  bool
		wantLog string
	}{
		{"key matches", &fakeKeys{}, true, ""},
		{"database down at first", &fakeKeys{errs: []error{errors.New("connection refused")}}, true, "not finished yet"},
		{"wrong key", &fakeKeys{errs: []error{codegen.ErrKeyMismatch}}, false, "put the right key back"},
		{"some links from another key", &fakeKeys{mixed: true}, false, "another CODEGEN_KEY"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var logs bytes.Buffer
			issued := codegen.NewIssued(gen, 100)
			startIssuedCheck(context.Background(), tt.keys, fakeIDs(50), issued, time.Millisecond, slog.New(slog.NewTextHandler(&logs, nil)))
			if on := !issued.Possible(neverIssued); on != tt.wantOn {
				t.Errorf("check on = %v, want %v", on, tt.wantOn)
			}
			if !strings.Contains(logs.String(), tt.wantLog) || (tt.wantLog == "" && logs.Len() > 0) {
				t.Errorf("log = %q, want %q", logs.String(), tt.wantLog)
			}
		})
	}
}

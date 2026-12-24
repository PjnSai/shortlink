package main

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/PjnSai/shortlink/internal/config"
	"github.com/PjnSai/shortlink/internal/invites"
	"github.com/PjnSai/shortlink/internal/store"
)

type fakeInvites struct {
	created []store.NewInvite
	list    []store.Invite
	revoked []int64
	cleared []int64
	mode    []bool
}

func (f *fakeInvites) Create(_ context.Context, n store.NewInvite) (store.Invite, error) {
	f.created = append(f.created, n)
	return store.Invite{ID: 7, Label: n.Label, MaxUses: n.MaxUses, ExpiresAt: time.Date(2027, 1, 20, 9, 0, 0, 0, time.UTC)}, nil
}

func (f *fakeInvites) List(context.Context) ([]store.Invite, error) { return f.list, nil }

func (f *fakeInvites) Revoke(_ context.Context, id int64) error {
	if id != 7 {
		return store.ErrInviteNotFound
	}
	f.revoked = append(f.revoked, id)
	return nil
}

func (f *fakeInvites) ClearLabel(_ context.Context, id int64) error {
	if id != 7 {
		return store.ErrInviteNotFound
	}
	f.cleared = append(f.cleared, id)
	return nil
}

func (f *fakeInvites) SetInviteMode(_ context.Context, on bool) error {
	f.mode = append(f.mode, on)
	return nil
}

var inviteLimits = config.InviteLimits{DefaultUses: 20, ExpireAfter: 720 * time.Hour, ModeCache: 10 * time.Second}

func TestInviteCreate(t *testing.T) {
	tests := []struct {
		name string
		args []string
		want store.NewInvite
	}{
		{"defaults", nil, store.NewInvite{MaxUses: 20, ExpiresIn: 720 * time.Hour}},
		{"the longest allowed", []string{"--days", "365"}, store.NewInvite{MaxUses: 20, ExpiresIn: 8760 * time.Hour}},
		{"everything set", []string{"--uses", "1", "--days", "7", "--label", "for Sam"}, store.NewInvite{MaxUses: 1, ExpiresIn: 168 * time.Hour, Label: "for Sam"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &fakeInvites{}
			var out bytes.Buffer
			if err := invite(context.Background(), f, inviteLimits, append([]string{"create"}, tt.args...), &out); err != nil {
				t.Fatal(err)
			}
			got := f.created[0]
			if got.MaxUses != tt.want.MaxUses || got.ExpiresIn != tt.want.ExpiresIn || got.Label != tt.want.Label {
				t.Errorf("stored %+v, want %+v", got, tt.want)
			}
			printed, _, _ := strings.Cut(out.String(), "\n")
			if hash, ok := invites.Hash(printed); !ok || !bytes.Equal(hash, got.CodeHash) {
				t.Errorf("the printed code %q doesn't match the stored hash", printed)
			}
		})
	}
}

func TestInviteCommandsRejectBadInput(t *testing.T) {
	for _, args := range [][]string{
		{},
		{"destroy"},
		{"list", "extra"},
		{"revoke"},
		{"revoke", "ABCD-EFGH"},
		{"clear-label"},
		{"clear-label", "for Sam"},
		{"create", "--uses", "0"},
		{"create", "--uses", "many"},
		{"create", "--days", "0"},
		{"create", "--days", "-3"},
		{"create", "--days", "366"},
		{"create", "--days", "999999999"},
		{"create", "--label", "for", "Sam"},
		{"create", "--label", strings.Repeat("x", 101)},
		{"create", "--colour", "red"},
	} {
		f := &fakeInvites{}
		if err := invite(context.Background(), f, inviteLimits, args, &bytes.Buffer{}); err == nil {
			t.Errorf("%q was accepted", args)
		}
		if len(f.created)+len(f.revoked)+len(f.cleared) > 0 {
			t.Errorf("%q changed something", args)
		}
	}
	if err := invite(context.Background(), &fakeInvites{}, inviteLimits, []string{"revoke", "8"}, &bytes.Buffer{}); !errors.Is(err, store.ErrInviteNotFound) {
		t.Errorf("unknown id: %v", err)
	}
}

func TestInviteListAndRevoke(t *testing.T) {
	f := &fakeInvites{list: []store.Invite{{ID: 7, Label: "for Sam", MaxUses: 5, Uses: 2, State: store.InviteActive, ExpiresAt: time.Date(2027, 1, 20, 9, 0, 0, 0, time.UTC)}}}
	var out bytes.Buffer
	if err := invite(context.Background(), f, inviteLimits, []string{"list"}, &out); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"7", "active", "2/5", "2027-01-20", "for Sam"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("list doesn't show %q:\n%s", want, out.String())
		}
	}
	if err := invite(context.Background(), f, inviteLimits, []string{"revoke", "7"}, &out); err != nil || len(f.revoked) != 1 {
		t.Errorf("revoke: %v, %v", f.revoked, err)
	}
}

func TestInviteClearLabel(t *testing.T) {
	f := &fakeInvites{}
	if err := invite(context.Background(), f, inviteLimits, []string{"clear-label", "7"}, &bytes.Buffer{}); err != nil || len(f.cleared) != 1 || len(f.revoked) != 0 {
		t.Errorf("cleared %v, revoked %v, %v", f.cleared, f.revoked, err)
	}
	if err := invite(context.Background(), f, inviteLimits, []string{"clear-label", "8"}, &bytes.Buffer{}); !errors.Is(err, store.ErrInviteNotFound) {
		t.Errorf("unknown id: %v", err)
	}
}

func TestInviteModeCommand(t *testing.T) {
	f := &fakeInvites{}
	for _, arg := range []string{"on", "off"} {
		if err := setInviteMode(context.Background(), f, inviteLimits, []string{arg}, &bytes.Buffer{}); err != nil {
			t.Fatal(err)
		}
	}
	if len(f.mode) != 2 || !f.mode[0] || f.mode[1] {
		t.Errorf("mode set to %v, want on then off", f.mode)
	}
	for _, args := range [][]string{{}, {"ON"}, {"true"}, {"on", "off"}} {
		if err := setInviteMode(context.Background(), f, inviteLimits, args, &bytes.Buffer{}); err == nil {
			t.Errorf("%q was accepted", args)
		}
	}
}

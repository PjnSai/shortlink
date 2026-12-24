package main

import (
	"bytes"
	"context"
	"errors"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/pquerna/otp/totp"

	"github.com/PjnSai/shortlink/internal/auth"
	"github.com/PjnSai/shortlink/internal/config"
	"github.com/PjnSai/shortlink/internal/store"
)

const newPhrase = "a long phrase for tests"

type fakeAdminStore struct {
	account *store.AdminAccount
	saved   []string
	hash    string
	sealed  []byte
	step    int64
}

func (f *fakeAdminStore) Account(context.Context) (store.AdminAccount, error) {
	if f.account == nil {
		return store.AdminAccount{}, store.ErrNoAdmin
	}
	return *f.account, nil
}

func (f *fakeAdminStore) Create(_ context.Context, a store.AdminAccount, step int64) error {
	f.saved = append(f.saved, "create "+a.Username)
	f.hash, f.sealed, f.step = a.PasswordHash, a.SealedSecret, step
	return nil
}

func (f *fakeAdminStore) ResetPassword(_ context.Context, hash string) error {
	f.saved = append(f.saved, "password")
	f.hash = hash
	return nil
}

func (f *fakeAdminStore) ResetTOTP(_ context.Context, sealed []byte, step int64) error {
	f.saved = append(f.saved, "2fa")
	f.sealed, f.step = sealed, step
	return nil
}

// typist answers prompts. "CODE" is answered with the right code for the
// setup key on screen, like someone reading it off their phone.
type typist struct {
	t       *testing.T
	out     *bytes.Buffer
	answers []string
	hidden  int
}

var setupKey = regexp.MustCompile(`Setup key: (\S+)`)

func (p *typist) Line(_ context.Context, prompt string) (string, error) {
	if strings.Contains(strings.ToLower(prompt), "password") {
		p.t.Errorf("%q shows what's typed", prompt)
	}
	return p.next()
}

func (p *typist) Hidden(context.Context, string) (string, error) {
	p.hidden++
	return p.next()
}

func (p *typist) next() (string, error) {
	if len(p.answers) == 0 {
		return "", errors.New("nothing left to type")
	}
	a := p.answers[0]
	p.answers = p.answers[1:]
	if a != "CODE" {
		return a, nil
	}
	found := setupKey.FindStringSubmatch(p.out.String())
	if found == nil {
		p.t.Fatal("no setup key was shown before asking for a code")
	}
	code, err := totp.GenerateCode(found[1], commandTime)
	return code[:3] + " " + code[3:], err
}

type fakeLeaks struct {
	leaked bool
	err    error
}

func (f fakeLeaks) Leaked(context.Context, string) (bool, error) { return f.leaked, f.err }

var commandTime = time.Date(2026, 12, 23, 9, 0, 0, 0, time.UTC)

func newAdminCommand(t *testing.T, s *fakeAdminStore, answers ...string) (adminCommand, *bytes.Buffer) {
	t.Helper()
	keys, err := auth.NewKeys(bytes.Repeat([]byte{4}, 32))
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	return adminCommand{
		store:  s,
		keys:   keys,
		limits: config.AdminLimits{Argon2MemoryKiB: config.MinArgon2MemoryKiB, Argon2Passes: config.MinArgon2Passes, Argon2Lanes: 1},
		ask:    &typist{t: t, out: &out, answers: answers},
		leaks:  fakeLeaks{},
		out:    &out,
		now:    func() time.Time { return commandTime },
	}, &out
}

func TestAdminCreate(t *testing.T) {
	s := &fakeAdminStore{}
	c, out := newAdminCommand(t, s, "owner", newPhrase, newPhrase, "CODE")
	if err := c.run(context.Background(), []string{"create"}); err != nil {
		t.Fatal(err)
	}
	if len(s.saved) != 1 || s.saved[0] != "create owner" {
		t.Fatalf("saved %v", s.saved)
	}
	if ok, err := auth.VerifyPassword(newPhrase, s.hash); err != nil || !ok {
		t.Errorf("stored hash doesn't match the password: %v", err)
	}
	shown := setupKey.FindStringSubmatch(out.String())[1]
	if got, err := c.keys.OpenSecret("owner", s.sealed); err != nil || got != shown {
		t.Errorf("stored secret = %q, shown %q, %v", got, shown, err)
	}
	if !strings.Contains(out.String(), "otpauth://totp/shortlink:owner?") {
		t.Errorf("no setup URI: %s", out.String())
	}
	// So the code just typed can't be used to log in as well.
	if s.step != commandTime.Unix()/30 {
		t.Errorf("used step = %d", s.step)
	}
	if strings.Contains(out.String(), newPhrase) || c.ask.(*typist).hidden != 2 {
		t.Error("the password was shown")
	}
}

func TestAdminResets(t *testing.T) {
	s := &fakeAdminStore{account: &store.AdminAccount{Username: "owner"}}
	c, _ := newAdminCommand(t, s, newPhrase, newPhrase)
	if err := c.run(context.Background(), []string{"reset-password"}); err != nil {
		t.Fatal(err)
	}
	if ok, _ := auth.VerifyPassword(newPhrase, s.hash); !ok {
		t.Error("the new password wasn't stored")
	}
	c, _ = newAdminCommand(t, s, "123", "CODE")
	if err := c.run(context.Background(), []string{"reset-2fa"}); err != nil {
		t.Fatalf("a mistyped code should get another go: %v", err)
	}
	if _, err := c.keys.OpenSecret("owner", s.sealed); err != nil {
		t.Error(err)
	}
	if strings.Join(s.saved, " ") != "password 2fa" {
		t.Errorf("saved %v", s.saved)
	}
}

func TestAdminCommandsSaveNothingWhenSomethingIsWrong(t *testing.T) {
	owner := &store.AdminAccount{Username: "owner"}
	tests := []struct {
		name    string
		account *store.AdminAccount
		args    []string
		answers []string
		leaks   fakeLeaks
		want    string
	}{
		{"no command", nil, nil, nil, fakeLeaks{}, "usage"},
		{"unknown command", nil, []string{"delete"}, nil, fakeLeaks{}, "usage"},
		{"password as an argument", owner, []string{"reset-password", newPhrase}, nil, fakeLeaks{}, "usage"},
		{"already an admin", owner, []string{"create"}, nil, fakeLeaks{}, "already"},
		{"nobody to reset the password of", nil, []string{"reset-password"}, nil, fakeLeaks{}, "no admin"},
		{"nobody to reset 2FA for", nil, []string{"reset-2fa"}, nil, fakeLeaks{}, "no admin"},
		{"bad username", nil, []string{"create"}, []string{"The Owner"}, fakeLeaks{}, "username"},
		{"short password", owner, []string{"reset-password"}, []string{"fourteen chars"}, fakeLeaks{}, "at least 15"},
		{"typed differently", owner, []string{"reset-password"}, []string{newPhrase, newPhrase + "x"}, fakeLeaks{}, "different"},
		{"leaked password", owner, []string{"reset-password"}, []string{newPhrase, newPhrase}, fakeLeaks{leaked: true}, "known leak"},
		{"leak check down", owner, []string{"reset-password"}, []string{newPhrase, newPhrase}, fakeLeaks{err: errors.New("timeout")}, "couldn't be checked"},
		{"three wrong codes", owner, []string{"reset-2fa"}, []string{"1", "2", "3", "CODE"}, fakeLeaks{}, "no correct code"},
		{"stopped at the code", nil, []string{"create"}, []string{"owner", newPhrase, newPhrase}, fakeLeaks{}, "nothing left"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := &fakeAdminStore{account: tt.account}
			c, _ := newAdminCommand(t, s, tt.answers...)
			c.leaks = tt.leaks
			err := c.run(context.Background(), tt.args)
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %v, want one mentioning %q", err, tt.want)
			}
			if err != nil && strings.Contains(err.Error(), newPhrase) {
				t.Error("the error shows the password")
			}
			if len(s.saved) != 0 {
				t.Errorf("saved %v", s.saved)
			}
		})
	}
}

func TestPasswordsNeedARealTerminal(t *testing.T) {
	// Not a terminal, like a pipe or a scheduled task.
	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	stdin := os.Stdin
	os.Stdin = null
	t.Cleanup(func() {
		os.Stdin = stdin
		_ = null.Close()
	})
	if _, err := (terminal{}).Hidden(context.Background(), ""); err == nil || !strings.Contains(err.Error(), "terminal") {
		t.Errorf("error = %v", err)
	}
}

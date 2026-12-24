package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"time"

	"golang.org/x/term"

	"github.com/PjnSai/shortlink/internal/auth"
	"github.com/PjnSai/shortlink/internal/config"
	"github.com/PjnSai/shortlink/internal/store"
)

// codeTries is how many times a code can be mistyped while setting up 2FA.
const codeTries = 3

// adminName is the CHECK constraint on admin_users.username.
var adminName = regexp.MustCompile(`^[a-z0-9._-]{3,32}$`)

type adminStore interface {
	Account(ctx context.Context) (store.AdminAccount, error)
	Create(ctx context.Context, a store.AdminAccount, usedStep int64) error
	ResetPassword(ctx context.Context, passwordHash string) error
	ResetTOTP(ctx context.Context, sealedSecret []byte, usedStep int64) error
}

// prompter asks the person at the keyboard. Hidden doesn't show what's typed.
type prompter interface {
	Line(ctx context.Context, prompt string) (string, error)
	Hidden(ctx context.Context, prompt string) (string, error)
}

type leakChecker interface {
	Leaked(ctx context.Context, password string) (bool, error)
}

type adminCommand struct {
	store  adminStore
	keys   *auth.Keys
	limits config.AdminLimits
	ask    prompter
	leaks  leakChecker
	out    io.Writer
	now    func() time.Time
}

func adminCommands(ctx context.Context, args []string) error {
	cfg, err := config.LoadForAdmin()
	if err != nil {
		return err
	}
	keys, err := auth.NewKeys(cfg.AdminKey)
	if err != nil {
		return err
	}
	pool, err := store.Open(ctx, cfg.DatabaseURL, cfg.Limits.Database)
	if err != nil {
		return err
	}
	defer pool.Close()
	c := adminCommand{
		store:  store.NewAdmin(pool, cfg.Limits.Admin),
		keys:   keys,
		limits: cfg.Limits.Admin,
		ask:    terminal{},
		leaks:  auth.NewLeakChecker(),
		out:    os.Stdout,
		now:    time.Now,
	}
	return c.run(ctx, args)
}

func (c adminCommand) run(ctx context.Context, args []string) error {
	if len(args) == 1 {
		switch args[0] {
		case "create":
			return c.create(ctx)
		case "reset-password":
			return c.resetPassword(ctx)
		case "reset-2fa":
			return c.resetTOTP(ctx)
		}
	}
	return errors.New("usage: shortlink admin create | reset-password | reset-2fa")
}

func (c adminCommand) create(ctx context.Context) error {
	// Asked first, so nobody types a password for nothing.
	if _, err := c.store.Account(ctx); err == nil {
		return store.ErrAdminExists
	} else if !errors.Is(err, store.ErrNoAdmin) {
		return err
	}
	username, err := c.ask.Line(ctx, "Username: ")
	if err != nil {
		return err
	}
	if !adminName.MatchString(username) {
		return errors.New("the username must be 3 to 32 of a-z, 0-9, dot, dash and underscore")
	}
	hash, err := c.newPassword(ctx)
	if err != nil {
		return err
	}
	sealed, step, err := c.newTOTP(ctx, username)
	if err != nil {
		return err
	}
	if err := c.store.Create(ctx, store.AdminAccount{Username: username, PasswordHash: hash, SealedSecret: sealed}, step); err != nil {
		return err
	}
	_, _ = fmt.Fprintln(c.out, "Admin account created. The code you just used won't work again, so wait for the next one to log in.")
	return nil
}

func (c adminCommand) resetPassword(ctx context.Context) error {
	if _, err := c.store.Account(ctx); err != nil {
		return err
	}
	hash, err := c.newPassword(ctx)
	if err != nil {
		return err
	}
	if err := c.store.ResetPassword(ctx, hash); err != nil {
		return err
	}
	_, _ = fmt.Fprintln(c.out, "Password changed. Any session has ended, and waits and blocks are cleared.")
	return nil
}

func (c adminCommand) resetTOTP(ctx context.Context) error {
	account, err := c.store.Account(ctx)
	if err != nil {
		return err
	}
	sealed, step, err := c.newTOTP(ctx, account.Username)
	if err != nil {
		return err
	}
	if err := c.store.ResetTOTP(ctx, sealed, step); err != nil {
		return err
	}
	_, _ = fmt.Fprintln(c.out, "2FA changed. The old codes no longer work, any session has ended, and waits and blocks are cleared.")
	return nil
}

func (c adminCommand) newPassword(ctx context.Context) (hash string, err error) {
	_, _ = fmt.Fprintf(c.out, "Choose a password of %d to %d characters. It isn't shown as you type.\n",
		auth.MinPasswordLength, auth.MaxPasswordLength)
	password, err := c.ask.Hidden(ctx, "New password: ")
	if err != nil {
		return "", err
	}
	if err := auth.CheckPasswordLength(password); err != nil {
		return "", err
	}
	again, err := c.ask.Hidden(ctx, "Same again: ")
	if err != nil {
		return "", err
	}
	if again != password {
		return "", errors.New("the two passwords are different, so nothing was saved")
	}
	leaked, err := c.leaks.Leaked(ctx, password)
	if err != nil {
		return "", fmt.Errorf("the password couldn't be checked against known leaks, so nothing was saved: %w", err)
	}
	if leaked {
		return "", errors.New("that password is in a known leak, so nothing was saved: choose another")
	}
	return auth.HashPassword(password, c.limits)
}

// newTOTP returns only once a code from the new secret has been typed in, so
// a setup that went wrong can't lock the owner out.
func (c adminCommand) newTOTP(ctx context.Context, username string) (sealed []byte, usedStep int64, err error) {
	secret, uri, err := auth.NewTOTP(username)
	if err != nil {
		return nil, 0, err
	}
	_, _ = fmt.Fprintf(c.out, "\nAdd this to your authenticator app. Anyone who sees it can make your codes.\n\n  Setup key: %s\n  Setup URI: %s\n\n", secret, uri)
	for range codeTries {
		code, err := c.ask.Line(ctx, "Code from the app: ")
		if err != nil {
			return nil, 0, err
		}
		if step := auth.CheckCode(secret, strings.ReplaceAll(code, " ", ""), c.now()); step > 0 {
			return c.keys.SealSecret(username, secret), step, nil
		}
		_, _ = fmt.Fprintln(c.out, "That code is wrong. If it keeps happening, check the clocks on this PC and the phone.")
	}
	return nil, 0, errors.New("no correct code was entered, so nothing was saved")
}

// terminal asks on the real one. It refuses anything else, so a password
// can't be piped in from a file or the shell history.
type terminal struct{}

func (terminal) Line(ctx context.Context, prompt string) (string, error) {
	return ask(ctx, prompt, func(int) (string, error) {
		// One byte at a time, so nothing typed ahead for the next prompt is
		// lost in a buffer.
		var line []byte
		b := make([]byte, 1)
		for {
			if _, err := os.Stdin.Read(b); err != nil {
				return "", err
			}
			if b[0] == '\n' {
				return strings.TrimSpace(string(line)), nil
			}
			line = append(line, b[0])
		}
	})
}

func (terminal) Hidden(ctx context.Context, prompt string) (string, error) {
	return ask(ctx, prompt, func(fd int) (string, error) {
		b, err := term.ReadPassword(fd)
		_, _ = fmt.Fprintln(os.Stderr)
		return string(b), err
	})
}

// ask stops waiting on Ctrl+C and puts the terminal back as it was, since a
// hidden prompt turns off showing what's typed.
func ask(ctx context.Context, prompt string, read func(fd int) (string, error)) (string, error) {
	fd := int(os.Stdin.Fd()) //nolint:gosec // a file descriptor always fits
	before, err := term.GetState(fd)
	if err != nil {
		return "", errors.New("this has to be run in a terminal, so that passwords can be typed without being shown")
	}
	_, _ = fmt.Fprint(os.Stderr, prompt)

	type answer struct {
		text string
		err  error
	}
	done := make(chan answer, 1)
	go func() {
		text, err := read(fd)
		done <- answer{text, err}
	}()
	select {
	case a := <-done:
		if a.err != nil {
			return "", fmt.Errorf("reading what was typed: %w", a.err)
		}
		return a.text, nil
	case <-ctx.Done():
		_ = term.Restore(fd, before)
		_, _ = fmt.Fprintln(os.Stderr)
		return "", errors.New("stopped, nothing was saved")
	}
}

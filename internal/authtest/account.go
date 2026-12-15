package authtest

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/deicod/auth/core"
	"github.com/deicod/auth/email"
)

// VerificationSender captures verification tokens for sequential test requests.
type VerificationSender struct {
	email.NopSender
	tokens chan string
}

func NewVerificationSender() VerificationSender {
	return VerificationSender{tokens: make(chan string, 1)}
}

func (s VerificationSender) SendVerification(ctx context.Context, _ core.User, token string) error {
	select {
	case s.tokens <- token:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s VerificationSender) Next(t *testing.T) string {
	t.Helper()
	select {
	case token := <-s.tokens:
		return token
	case <-time.After(5 * time.Second):
		t.Fatal("timed out waiting for verification")
		return ""
	}
}

// RunAccountFlows exercises the same mail, credential and session behavior on
// every backend, including standalone MongoDB.
func RunAccountFlows(t *testing.T, newService func(email.Sender) Service) {
	t.Helper()
	ctx := t.Context()
	mailer := NewVerificationSender()
	svc := newService(mailer)
	user, err := svc.Register(ctx, core.RegisterCommand{Email: "alice@example.com", Username: "alice", Password: password})
	must(t, err)
	original := mailer.Next(t)
	must(t, svc.ResendVerificationEmail(ctx, core.ResendVerificationEmailCommand{Email: " ALICE@example.com "}))
	fresh := mailer.Next(t)
	if fresh == "" || fresh == original {
		t.Fatal("expected a fresh verification token")
	}
	result, err := svc.VerifyEmail(ctx, core.VerifyEmailCommand{Token: fresh})
	must(t, err)
	if !result.User.IsVerified || result.User.ID != user.User.ID {
		t.Fatal("resend did not verify the correct user")
	}
	if _, err := svc.VerifyEmail(ctx, core.VerifyEmailCommand{Token: fresh}); !errors.Is(err, core.ErrTokenConsumed) {
		t.Fatalf("verification replay: %v", err)
	}

	other, err := svc.Register(ctx, core.RegisterCommand{Email: "bob@example.com", Username: "bob", Password: password})
	must(t, err)
	mailer.Next(t)
	login, err := svc.Login(ctx, core.LoginCommand{Email: user.User.Email, Password: password})
	must(t, err)
	id := user.User.ID
	for _, tc := range []struct {
		id            core.ID
		current, next string
		want          error
	}{
		{id, "wrong", "new-password", core.ErrInvalidCredentials},
		{"malformed", password, "new-password", core.ErrInvalidCredentials},
		{id, password, "weak", core.ErrInvalidInput},
	} {
		_, err := svc.ChangePassword(ctx, core.ChangePasswordCommand{UserID: tc.id, CurrentPassword: tc.current, NewPassword: tc.next})
		if !errors.Is(err, tc.want) {
			t.Fatalf("ChangePassword error = %v, want %v", err, tc.want)
		}
	}
	must(t, svc.VerifyPassword(ctx, id, password))
	before, _, err := svc.AuthenticateSession(ctx, user.Token)
	must(t, err)
	_, _, err = svc.AuthenticateSession(ctx, login.Token)
	must(t, err)

	// Two requests using the same previous password can have only one winner.
	type outcome struct {
		password string
		user     core.UserPublic
		err      error
	}
	start := make(chan struct{})
	done := make(chan outcome, 2)
	for _, next := range []string{"first-password", "second-password"} {
		go func() {
			<-start
			updated, err := svc.ChangePassword(ctx, core.ChangePasswordCommand{UserID: id, CurrentPassword: password, NewPassword: next})
			done <- outcome{next, updated, err}
		}()
	}
	close(start)
	a, b := <-done, <-done
	assertOneSuccess(t, a.err, b.err, core.ErrInvalidCredentials)
	if a.err != nil {
		a, b = b, a
	}
	if a.user.ID != id || !a.user.IsVerified || a.user.UpdatedAt.Before(before.UpdatedAt) ||
		before.LastLoginAt == nil || a.user.LastLoginAt == nil || !a.user.LastLoginAt.Equal(*before.LastLoginAt) {
		t.Fatal("incorrect public user or login timestamp after change")
	}
	for _, token := range []string{user.Token, login.Token} {
		if _, _, err := svc.AuthenticateSession(ctx, token); !errors.Is(err, core.ErrSessionNotFound) {
			t.Fatalf("session after password change: %v", err)
		}
	}
	_, _, err = svc.AuthenticateSession(ctx, other.Token)
	must(t, err)
	must(t, svc.VerifyPassword(ctx, other.User.ID, password))
	for _, invalid := range []string{password, b.password} {
		if _, err := svc.Login(ctx, core.LoginCommand{Email: user.User.Email, Password: invalid}); !errors.Is(err, core.ErrInvalidCredentials) {
			t.Fatalf("old or losing password: %v", err)
		}
	}
	_, err = svc.Login(ctx, core.LoginCommand{Email: user.User.Email, Password: a.password})
	must(t, err)
}

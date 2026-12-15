package services

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/deicod/auth/core"
	"github.com/deicod/auth/email"
	"github.com/deicod/auth/internal/security"
)

type resendUsers struct {
	UserStore
	lookup func(context.Context, string) (core.User, error)
}

func (u resendUsers) FindByEmail(ctx context.Context, address string) (core.User, error) {
	return u.lookup(ctx, address)
}

type verificationMailer struct {
	email.NopSender
	send func(context.Context, core.User, string) error
}

func (m verificationMailer) SendVerification(ctx context.Context, user core.User, token string) error {
	return m.send(ctx, user, token)
}

func TestResendVerificationEmail(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		svc, deps := newTestService(t)
		svc.tokenCfg.VerificationTTL = 2 * time.Hour
		res, err := svc.Register(t.Context(), core.RegisterCommand{Email: "alice@example.com", Username: "alice", Password: "password123"})
		if err != nil {
			t.Fatal(err)
		}
		before := deps.users.users[res.User.ID]
		original := deps.mailer.verificationTokens[0]

		// Block both the lookup and delivery to prove neither delays the caller.
		lookup, delivery := make(chan struct{}), make(chan struct{})
		checkContext := func(ctx context.Context) {
			if deadline, ok := ctx.Deadline(); !ok || time.Until(deadline) != asyncTaskTimeout || ctx.Err() != nil {
				t.Error("expected a detached, bounded worker context")
			}
		}
		svc.stores.Users = resendUsers{deps.users, func(ctx context.Context, address string) (core.User, error) {
			checkContext(ctx)
			<-lookup
			return deps.users.FindByEmail(ctx, address)
		}}
		svc.mailer = verificationMailer{send: func(ctx context.Context, user core.User, token string) error {
			checkContext(ctx)
			if user.ID != res.User.ID || user.Email != res.User.Email {
				t.Error("unexpected recipient")
			}
			<-delivery
			return deps.mailer.SendVerification(ctx, user, token)
		}}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		cmd := core.ResendVerificationEmailCommand{Email: "  ALICE@Example.com "}
		if err := svc.ResendVerificationEmail(ctx, cmd); err != nil {
			t.Fatal(err)
		}
		close(lookup)
		synctest.Wait()
		if len(deps.verifications.tokens) != 2 {
			t.Fatal("expected a new record before delivery")
		}
		close(delivery)
		synctest.Wait()
		if len(deps.mailer.verificationTokens) != 2 || deps.users.users[res.User.ID] != before {
			t.Fatal("resend did not deliver exactly once with unchanged account")
		}
		fresh := deps.mailer.verificationTokens[1]
		record, err := deps.verifications.FindByHash(ctx, security.HashToken(fresh))
		if err != nil || fresh == original || fresh == "" || record.UserID != res.User.ID ||
			record.ExpiresAt.Sub(record.CreatedAt) != svc.tokenCfg.VerificationTTL || record.ConsumedAt != nil {
			t.Fatal("expected a fresh hashed token with the configured lifetime")
		}
		if _, err := deps.verifications.FindByHash(ctx, security.HashToken(original)); err != nil {
			t.Fatal("registration token was removed")
		}
		verified, err := svc.VerifyEmail(t.Context(), core.VerifyEmailCommand{Token: fresh})
		if err != nil || !verified.User.IsVerified {
			t.Fatalf("fresh verification failed: %v", err)
		}

		for _, address := range []string{res.User.Email, "unknown@example.com", "invalid", ""} {
			if err := svc.ResendVerificationEmail(ctx, core.ResendVerificationEmailCommand{Email: address}); err != nil {
				t.Fatal(err)
			}
			synctest.Wait()
		}
		if len(deps.mailer.verificationTokens) != 2 || len(deps.verifications.tokens) != 2 {
			t.Fatal("ineligible address received a token")
		}
		svc.stores.Users = resendUsers{deps.users, func(context.Context, string) (core.User, error) {
			t.Error("oversized address reached storage")
			return core.User{}, core.ErrUserNotFound
		}}
		cmd.Email = strings.Repeat(" ", maxEmailLength) + res.User.Email
		if err := svc.ResendVerificationEmail(ctx, cmd); !errors.Is(err, core.ErrInvalidInput) {
			t.Fatalf("oversized email: %v", err)
		}
	})
}

type failingGenerator struct{ err error }

func (g failingGenerator) Generate() (string, string, error) { return "", "", g.err }

type resendTokens struct {
	VerificationStore
	createErr, deleteErr error
}

func (s resendTokens) Create(ctx context.Context, params CreateVerificationParams) (core.VerificationToken, error) {
	if s.createErr != nil {
		return core.VerificationToken{}, s.createErr
	}
	return s.VerificationStore.Create(ctx, params)
}

func (s resendTokens) DeleteByID(ctx context.Context, id core.ID) error {
	if _, ok := ctx.Deadline(); !ok || ctx.Err() != nil {
		return errors.New("invalid cleanup context")
	}
	if s.deleteErr != nil {
		return s.deleteErr
	}
	return s.VerificationStore.DeleteByID(ctx, id)
}

func TestResendFailureAndRetry(t *testing.T) {
	for _, stage := range []string{"lookup", "generate", "create", "delivery", "timeout", "cleanup"} {
		t.Run(stage, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				svc, deps := newTestService(t)
				ctx := t.Context()
				user, err := svc.Register(ctx, core.RegisterCommand{Email: "private@example.com", Username: "alice", Password: "password123"})
				if err != nil {
					t.Fatal(err)
				}
				before := deps.users.users[user.User.ID]
				original := deps.mailer.verificationTokens[0]
				var logs bytes.Buffer
				defer log.SetOutput(log.Writer())
				log.SetOutput(&logs)
				failure := errors.New("sensitive dependency details")
				worker := *svc
				tokens := resendTokens{VerificationStore: deps.verifications}
				switch stage {
				case "lookup":
					worker.stores.Users = resendUsers{deps.users, func(context.Context, string) (core.User, error) {
						return core.User{}, failure
					}}
				case "generate":
					worker.tokenGenerator = failingGenerator{failure}
				case "create":
					tokens.createErr = failure
				case "cleanup":
					tokens.deleteErr = failure
				}
				worker.stores.Verifications = tokens
				var attempted string
				worker.mailer = verificationMailer{send: func(ctx context.Context, u core.User, token string) error {
					attempted = token
					if stage == "timeout" {
						<-ctx.Done()
					}
					return fmt.Errorf("%w: %s %s %s", failure, u.Email, token, security.HashToken(token))
				}}
				cmd := core.ResendVerificationEmailCommand{Email: user.User.Email}
				if err := worker.ResendVerificationEmail(ctx, cmd); err != nil {
					t.Fatal(err)
				}
				if stage == "timeout" {
					time.Sleep(asyncTaskTimeout + time.Second)
				}
				synctest.Wait()
				wantSend := stage == "delivery" || stage == "timeout" || stage == "cleanup"
				if (attempted != "") != wantSend || logs.Len() == 0 {
					t.Fatal("unexpected delivery or missing failure log")
				}
				for _, secret := range []string{attempted, security.HashToken(attempted), user.User.Email, failure.Error(), original} {
					if secret != "" && strings.Contains(logs.String(), secret) {
						t.Fatal("sensitive data in resend logs")
					}
				}
				if deps.users.users[user.User.ID] != before || len(deps.sessions.sessions) != 1 || deps.sessions.sessions[user.Session.ID].Revoked {
					t.Fatal("resend failure changed account or sessions")
				}
				if _, err := deps.verifications.FindByHash(ctx, security.HashToken(original)); err != nil {
					t.Fatal("previous verification lost")
				}
				if stage != "cleanup" && len(deps.verifications.tokens) != 1 {
					t.Fatal("failed attempt left an extra token")
				}
				if err := svc.ResendVerificationEmail(ctx, cmd); err != nil {
					t.Fatal(err)
				}
				synctest.Wait()
				if len(deps.mailer.verificationTokens) != 2 {
					t.Fatal("retry failed to deliver")
				}
				if _, err := svc.VerifyEmail(ctx, core.VerifyEmailCommand{Token: deps.mailer.verificationTokens[1]}); err != nil {
					t.Fatal(err)
				}
			})
		})
	}
}

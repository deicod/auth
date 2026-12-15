package services

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/deicod/auth/core"
)

type changeHasher struct {
	countingHasher
	hashes  int
	hashErr error
}

func (h *changeHasher) Hash(password string) (string, error) {
	h.hashes++
	if h.hashErr != nil {
		return "", h.hashErr
	}
	return h.countingHasher.Hash(password)
}

type changeUsers struct {
	*memUserStore
	lookups, updates  int
	readErr, writeErr error
}

func (u *changeUsers) FindByID(ctx context.Context, id core.ID) (core.User, error) {
	u.lookups++
	if u.readErr != nil {
		return core.User{}, u.readErr
	}
	return u.memUserStore.FindByID(ctx, id)
}

func (u *changeUsers) ChangePasswordHash(ctx context.Context, id core.ID, oldHash, newHash string, at time.Time) error {
	u.updates++
	if u.writeErr != nil {
		return u.writeErr
	}
	return u.memUserStore.ChangePasswordHash(ctx, id, oldHash, newHash, at)
}

type changeSessions struct {
	SessionStore
	revokes int
	err     error
}

func (s *changeSessions) RevokeByUser(ctx context.Context, id core.ID) error {
	s.revokes++
	if s.err != nil {
		return s.err
	}
	return s.SessionStore.RevokeByUser(ctx, id)
}

func TestChangePasswordFailures(t *testing.T) {
	failure := errors.New("operation failed")
	long := strings.Repeat("x", maxPasswordLength+1)
	for _, tc := range []struct {
		name                                        string
		want                                        error
		lookups, verifies, hashes, updates, revokes int
	}{
		{"oversized current", core.ErrInvalidCredentials, 0, 0, 0, 0, 0},
		{"oversized new", core.ErrInvalidInput, 0, 0, 0, 0, 0},
		{"too short", core.ErrInvalidInput, 0, 0, 0, 0, 0},
		{"complexity", core.ErrInvalidInput, 0, 0, 0, 0, 0},
		{"missing user", core.ErrInvalidCredentials, 1, 1, 0, 0, 0},
		{"mismatch", core.ErrInvalidCredentials, 1, 1, 0, 0, 0},
		{"lookup", failure, 1, 0, 0, 0, 0},
		{"hash", failure, 1, 1, 1, 0, 0},
		{"write", failure, 1, 1, 1, 1, 0},
		{"stale hash", core.ErrInvalidCredentials, 1, 1, 1, 1, 0},
		{"revoke", failure, 1, 1, 1, 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx := t.Context()
			auth, deps := newTestService(t)
			res, err := auth.Register(ctx, core.RegisterCommand{Email: "alice@example.com", Username: "alice", Password: "password123"})
			if err != nil {
				t.Fatal(err)
			}
			before := deps.users.users[res.User.ID]
			users := &changeUsers{memUserStore: deps.users}
			sessions := &changeSessions{SessionStore: deps.sessions}
			hasher := &changeHasher{}
			auth.hasher, auth.stores.Users, auth.stores.Sessions = hasher, users, sessions
			auth.passwordCfg.RequireSpecial = true
			cmd := core.ChangePasswordCommand{UserID: res.User.ID, CurrentPassword: "password123", NewPassword: "new-password!"}
			switch tc.name {
			case "oversized current":
				cmd.CurrentPassword = long
			case "oversized new":
				cmd.NewPassword = long
				auth.passwordCfg.Validation = false
			case "too short":
				cmd.NewPassword = "a!"
			case "complexity":
				cmd.NewPassword = "nospecials"
			case "missing user":
				cmd.UserID = "missing"
			case "mismatch":
				cmd.CurrentPassword = "wrong"
			case "lookup":
				users.readErr = failure
			case "hash":
				hasher.hashErr = failure
			case "write", "stale hash":
				users.writeErr = tc.want
			case "revoke":
				sessions.err = failure
			}
			got, err := NewManagementService(auth).ChangePassword(ctx, cmd)
			if !errors.Is(err, tc.want) || got != (core.UserPublic{}) {
				t.Fatalf("expected empty user with %v, got error %v", tc.want, err)
			}
			if users.lookups != tc.lookups || hasher.verifyCalls != tc.verifies || hasher.hashes != tc.hashes || users.updates != tc.updates || sessions.revokes != tc.revokes {
				t.Fatalf("unexpected work: lookups=%d verifies=%d hashes=%d updates=%d revokes=%d", users.lookups, hasher.verifyCalls, hasher.hashes, users.updates, sessions.revokes)
			}
			after := deps.users.users[res.User.ID]
			if tc.name == "revoke" {
				if after.PasswordHash == before.PasswordHash {
					t.Fatal("expected credential write before revocation")
				}
			} else if before != after {
				t.Fatal("failed change modified the user")
			}
			if deps.sessions.sessions[res.Session.ID].Revoked {
				t.Fatal("failed change revoked a session")
			}
		})
	}
}

func TestChangePasswordRequiresConditionalStore(t *testing.T) {
	auth, deps := newTestService(t)
	res, err := auth.Register(t.Context(), core.RegisterCommand{Email: "alice@example.com", Username: "alice", Password: "password123"})
	if err != nil {
		t.Fatal(err)
	}
	svc := NewManagementService(auth)
	auth.stores.Users = struct{ UserStore }{deps.users}
	cmd := core.ChangePasswordCommand{UserID: res.User.ID, CurrentPassword: "password123", NewPassword: "new-password"}
	if _, err := svc.ChangePassword(t.Context(), cmd); !errors.Is(err, errors.ErrUnsupported) {
		t.Fatalf("expected unsupported store, got %v", err)
	}
	auth.stores.Users = deps.users
	auth.passwordCfg.Validation = false
	cmd.NewPassword = "short"
	updated, err := svc.ChangePassword(t.Context(), cmd)
	if err != nil || updated.ID != res.User.ID || !deps.sessions.sessions[res.Session.ID].Revoked {
		t.Fatalf("expected a successful change with validation disabled: %v", err)
	}
	if err := svc.VerifyPassword(t.Context(), updated.ID, cmd.NewPassword); err != nil {
		t.Fatal(err)
	}
}

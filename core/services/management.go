package services

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/deicod/auth/core"
)

// ManagementService supplies optional management operations using the same
// stores and cryptographic dependencies as AuthService. User stores must enforce
// case-insensitive username uniqueness, including concurrent writes.
type ManagementService struct {
	auth *AuthService
}

// NewManagementService adds management operations to an existing auth service.
func NewManagementService(auth *AuthService) *ManagementService {
	return &ManagementService{auth: auth}
}

// VerifyPassword authenticates an identified user without creating a session or
// modifying the user. Missing users and mismatches have the same error and hash
// verification work. Oversized passwords fail before database or hashing work.
func (s *ManagementService) VerifyPassword(ctx context.Context, userID core.ID, password string) error {
	_, err := s.auth.userWithPassword(ctx, userID, password)
	return err
}

func (s *AuthService) userWithPassword(ctx context.Context, userID core.ID, password string) (core.User, error) {
	if len(password) > maxPasswordLength {
		return core.User{}, core.ErrInvalidCredentials
	}
	user, err := s.stores.Users.FindByID(ctx, userID)
	if err != nil {
		if errors.Is(err, core.ErrUserNotFound) {
			_ = s.hasher.Verify(s.dummyHash, password)
			return core.User{}, core.ErrInvalidCredentials
		}
		return core.User{}, err
	}
	if err := s.hasher.Verify(user.PasswordHash, password); err != nil {
		return core.User{}, core.ErrInvalidCredentials
	}
	return user, nil
}

// ChangePassword verifies the current password, changes the hash and revokes
// all sessions, including the caller's. Use a transaction for atomicity across
// the user and session stores. Custom user stores must implement PasswordChangeStore.
func (s *ManagementService) ChangePassword(ctx context.Context, cmd core.ChangePasswordCommand) (core.UserPublic, error) {
	if err := validatePassword(cmd.NewPassword, s.auth.passwordCfg); err != nil {
		return core.UserPublic{}, err
	}
	user, err := s.auth.userWithPassword(ctx, cmd.UserID, cmd.CurrentPassword)
	if err != nil {
		return core.UserPublic{}, err
	}
	store, ok := s.auth.stores.Users.(PasswordChangeStore)
	if !ok {
		return core.UserPublic{}, fmt.Errorf("conditional password update: %w", errors.ErrUnsupported)
	}
	hash, err := s.auth.hasher.Hash(cmd.NewPassword)
	if err != nil {
		return core.UserPublic{}, err
	}
	if err := store.ChangePasswordHash(ctx, user.ID, user.PasswordHash, hash, time.Now().UTC()); err != nil {
		return core.UserPublic{}, err
	}
	return s.auth.finishPasswordChange(ctx, user.ID)
}

// RevokeSessionsByUser revokes all of a user's sessions. Repeated calls, and
// calls for a missing user with a valid ID, succeed without changing user data.
func (s *ManagementService) RevokeSessionsByUser(ctx context.Context, userID core.ID) error {
	return s.auth.stores.Sessions.RevokeByUser(ctx, userID)
}

// UpdateUsername applies the same normalization, validation and availability
// rules as Register, preserving display casing and permitting case-only changes.
func (s *ManagementService) UpdateUsername(ctx context.Context, userID core.ID, username string) (core.UserPublic, error) {
	username, err := normalizeUsername(username)
	if err != nil {
		return core.UserPublic{}, err
	}
	if _, err := s.auth.stores.Users.FindByID(ctx, userID); err != nil {
		return core.UserPublic{}, err
	}
	if err := s.auth.ensureUsernameAvailable(ctx, username, userID); err != nil {
		return core.UserPublic{}, err
	}
	if err := s.auth.stores.Users.UpdateFields(ctx, userID, map[string]interface{}{
		"username":   username,
		"updated_at": time.Now().UTC(),
	}); err != nil {
		return core.UserPublic{}, err
	}
	user, err := s.auth.stores.Users.FindByID(ctx, userID)
	if err != nil {
		return core.UserPublic{}, err
	}
	return core.NewUserPublic(user), nil
}

// UpdateRole changes a user's auth role. Application authorization, locking and
// invariants belong to the caller, which can use a transaction-bound service.
func (s *ManagementService) UpdateRole(ctx context.Context, userID core.ID, role core.Role) (core.UserPublic, error) {
	if role != core.RoleUser && role != core.RoleAdmin {
		return core.UserPublic{}, fmt.Errorf("%w: invalid role", core.ErrInvalidInput)
	}
	if _, err := s.auth.stores.Users.FindByID(ctx, userID); err != nil {
		return core.UserPublic{}, err
	}
	if err := s.auth.stores.Users.UpdateFields(ctx, userID, map[string]interface{}{
		"role":       role,
		"updated_at": time.Now().UTC(),
	}); err != nil {
		return core.UserPublic{}, err
	}
	user, err := s.auth.stores.Users.FindByID(ctx, userID)
	if err != nil {
		return core.UserPublic{}, err
	}
	return core.NewUserPublic(user), nil
}

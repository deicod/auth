package services

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/mail"
	"strings"
	"time"
	"unicode"

	"github.com/deicod/auth/config"
	"github.com/deicod/auth/core"
	"github.com/deicod/auth/email"
	"github.com/deicod/auth/internal/security"
)

type AuthService struct {
	stores         Stores
	hasher         PasswordHasher
	sessionTokens  TokenGenerator
	tokenGenerator TokenGenerator
	sessionCfg     config.Session
	tokenCfg       config.Tokens
	passwordCfg    config.Password
	mailer         email.Sender
	dummyHash      string
	// Timeout for synchronous tasks like email sending in Register.
	syncTaskTimeout time.Duration
}

const (
	maxPasswordLength = 1024
	maxEmailLength    = core.MaxEmailLength
	// Limit token size to prevent hash/DB DoS from oversized inputs.
	// Single source of truth is core.MaxTokenLength (also enforced by the
	// HTTP layer before parsing Authorization headers).
	maxTokenLength = core.MaxTokenLength
	// Timeout for async tasks like email sending to prevent goroutine leaks.
	asyncTaskTimeout = 30 * time.Second
)

func New(deps Dependencies) (*AuthService, error) {
	if deps.Stores.Users == nil || deps.Stores.Sessions == nil || deps.Stores.Verifications == nil || deps.Stores.PasswordResets == nil || deps.Stores.EmailChanges == nil {
		return nil, errors.New("all stores are required")
	}
	if deps.Hasher == nil || deps.SessionTokens == nil || deps.TokenGenerator == nil {
		return nil, errors.New("crypto dependencies are required")
	}

	sessionCfg := deps.SessionCfg
	if sessionCfg.Length <= 0 {
		sessionCfg = config.DefaultSession()
	}

	tokenCfg := deps.TokenCfg
	defaults := config.DefaultTokens()
	if tokenCfg.VerificationTTL <= 0 {
		tokenCfg.VerificationTTL = defaults.VerificationTTL
	}
	if tokenCfg.ResetTTL <= 0 {
		tokenCfg.ResetTTL = defaults.ResetTTL
	}
	if tokenCfg.EmailChangeTTL <= 0 {
		tokenCfg.EmailChangeTTL = defaults.EmailChangeTTL
	}

	passwordCfg := deps.PasswordCfg
	if passwordCfg.MinLength <= 0 {
		passwordCfg = config.DefaultPassword()
	}

	mailer := deps.Mailer
	if mailer == nil {
		mailer = email.NopSender{}
	}

	// Generate a dummy hash for timing attack protection
	dummy, err := deps.Hasher.Hash("dummy_password_for_timing_protection")
	if err != nil {
		return nil, fmt.Errorf("failed to generate dummy hash: %w", err)
	}

	svc := &AuthService{
		stores:          deps.Stores,
		hasher:          deps.Hasher,
		sessionTokens:   deps.SessionTokens,
		tokenGenerator:  deps.TokenGenerator,
		sessionCfg:      sessionCfg,
		tokenCfg:        tokenCfg,
		passwordCfg:     passwordCfg,
		mailer:          mailer,
		dummyHash:       dummy,
		syncTaskTimeout: 5 * time.Second,
	}
	return svc, nil
}

func (s *AuthService) Register(ctx context.Context, cmd core.RegisterCommand) (core.AuthResult, error) {
	if len(cmd.Email) > maxEmailLength {
		return core.AuthResult{}, fmt.Errorf("%w: email too long", core.ErrInvalidInput)
	}
	// SECURITY: Reject oversized passwords before any DB lookup or Argon2
	// hashing. validatePassword also checks length, but it runs after the
	// email/username availability queries below; a ~1MB password would force
	// two DB round-trips before rejection, letting unauthenticated callers
	// burn database resources (rate limits are per-IP and IPs are spoofable
	// when TrustedProxies is unconfigured).
	if len(cmd.Password) > maxPasswordLength {
		return core.AuthResult{}, fmt.Errorf("%w: password too long", core.ErrInvalidInput)
	}
	email := normalizeEmail(cmd.Email)
	if !isValidEmail(email) {
		return core.AuthResult{}, fmt.Errorf("%w: invalid email format", core.ErrInvalidInput)
	}

	username, err := normalizeUsername(cmd.Username)
	if err != nil {
		return core.AuthResult{}, err
	}

	if err := s.ensureEmailAvailable(ctx, email, ""); err != nil {
		return core.AuthResult{}, err
	}
	if err := s.ensureUsernameAvailable(ctx, username, ""); err != nil {
		return core.AuthResult{}, err
	}

	if err := validatePassword(cmd.Password, s.passwordCfg); err != nil {
		return core.AuthResult{}, err
	}

	hashed, err := s.hasher.Hash(cmd.Password)
	if err != nil {
		return core.AuthResult{}, err
	}

	now := time.Now().UTC()
	user, err := s.stores.Users.Create(ctx, CreateUserParams{
		Email:        email,
		Username:     username,
		PasswordHash: hashed,
		Role:         core.RoleUser,
		IsVerified:   false,
		CreatedAt:    now,
		UpdatedAt:    now,
	})
	if err != nil {
		return core.AuthResult{}, err
	}

	token, verificationID, err := s.issueVerification(ctx, user)
	if err != nil {
		_ = s.stores.Users.DeleteByID(ctx, user.ID)
		return core.AuthResult{}, err
	}
	// SECURITY: Use a timeout for synchronous email sending to prevent DoS from slow SMTP servers.
	// If the client disconnects, ctx is cancelled and we abort.
	// If the server is slow, we abort after syncTaskTimeout to free resources.
	emailCtx, cancel := context.WithTimeout(ctx, s.syncTaskTimeout)
	defer cancel()

	if err := s.mailer.SendVerification(emailCtx, user, token); err != nil {
		_ = s.stores.Verifications.DeleteByID(ctx, verificationID)
		_ = s.stores.Users.DeleteByID(ctx, user.ID)
		return core.AuthResult{}, err
	}

	session, sessionToken, err := s.createSession(ctx, user.ID, cmd.UserAgent, cmd.IP)
	if err != nil {
		_ = s.stores.Verifications.DeleteByID(ctx, verificationID)
		_ = s.stores.Users.DeleteByID(ctx, user.ID)
		return core.AuthResult{}, err
	}

	result := core.AuthResult{
		User:    core.NewUserPublic(user),
		Session: core.NewSessionPublic(session),
		Token:   sessionToken,
	}
	return result, nil
}

func (s *AuthService) Login(ctx context.Context, cmd core.LoginCommand) (core.AuthResult, error) {
	if len(cmd.Password) > maxPasswordLength {
		return core.AuthResult{}, core.ErrInvalidCredentials
	}
	if len(cmd.Email) > maxEmailLength {
		return core.AuthResult{}, core.ErrInvalidCredentials
	}

	email := normalizeEmail(cmd.Email)
	user, err := s.stores.Users.FindByEmail(ctx, email)
	if err != nil {
		if errors.Is(err, core.ErrUserNotFound) {
			// Simulate password verification to prevent timing attacks (username enumeration)
			_ = s.hasher.Verify(s.dummyHash, cmd.Password)
			return core.AuthResult{}, core.ErrInvalidCredentials
		}
		return core.AuthResult{}, err
	}

	if err := s.hasher.Verify(user.PasswordHash, cmd.Password); err != nil {
		return core.AuthResult{}, core.ErrInvalidCredentials
	}

	now := time.Now().UTC()
	updates := map[string]interface{}{
		"last_login_at": now,
		"updated_at":    now,
	}
	_ = s.stores.Users.UpdateFields(ctx, user.ID, updates)

	session, token, err := s.createSession(ctx, user.ID, cmd.UserAgent, cmd.IP)
	if err != nil {
		return core.AuthResult{}, err
	}

	user.LastLoginAt = &now
	return core.AuthResult{
		User:    core.NewUserPublic(user),
		Session: core.NewSessionPublic(session),
		Token:   token,
	}, nil
}

func (s *AuthService) VerifyEmail(ctx context.Context, cmd core.VerifyEmailCommand) (core.VerifyEmailResult, error) {
	return s.verifyEmail(ctx, cmd, nil)
}

func (s *AuthService) verifyEmail(ctx context.Context, cmd core.VerifyEmailCommand, policy core.MutationPolicy) (core.VerifyEmailResult, error) {
	if len(cmd.Token) > maxTokenLength {
		// SECURITY: reject oversized tokens early to avoid hashing/DB work.
		return core.VerifyEmailResult{}, core.ErrTokenNotFound
	}
	hash := security.HashToken(cmd.Token)
	token, err := s.stores.Verifications.FindByHash(ctx, hash)
	if err != nil {
		if errors.Is(err, core.ErrTokenNotFound) {
			return core.VerifyEmailResult{}, core.ErrTokenNotFound
		}
		return core.VerifyEmailResult{}, err
	}

	if token.ConsumedAt != nil {
		return core.VerifyEmailResult{}, core.ErrTokenConsumed
	}
	if time.Now().UTC().After(token.ExpiresAt) {
		return core.VerifyEmailResult{}, core.ErrTokenExpired
	}
	if err := checkPolicy(ctx, policy, core.MutationVerifyEmail, token.UserID); err != nil {
		return core.VerifyEmailResult{}, err
	}

	now := time.Now().UTC()
	updates := map[string]interface{}{
		"is_verified": true,
		"verified_at": now,
		"updated_at":  now,
	}
	if err := s.stores.Users.UpdateFields(ctx, token.UserID, updates); err != nil {
		return core.VerifyEmailResult{}, err
	}
	if err := s.stores.Verifications.Consume(ctx, token.ID, now); err != nil {
		return core.VerifyEmailResult{}, err
	}

	user, err := s.stores.Users.FindByID(ctx, token.UserID)
	if err != nil {
		return core.VerifyEmailResult{}, err
	}
	return core.VerifyEmailResult{User: core.NewUserPublic(user)}, nil
}

// ResendVerificationEmail accepts requests without exposing account state or
// delivery failures. Only the input length limit is reported to the caller.
func (s *AuthService) ResendVerificationEmail(_ context.Context, cmd core.ResendVerificationEmailCommand) error {
	if len(cmd.Email) > maxEmailLength {
		return fmt.Errorf("%w: email too long", core.ErrInvalidInput)
	}
	email := normalizeEmail(cmd.Email)
	if len(email) > maxEmailLength || !isValidEmail(email) {
		return nil
	}

	// Keep even the lookup off the request path, independent of cancellation.
	go s.resendVerificationEmail(email)
	return nil
}

func (s *AuthService) resendVerificationEmail(email string) {
	ctx, cancel := context.WithTimeout(context.Background(), asyncTaskTimeout)
	defer cancel()

	// Dependency errors can contain addresses, tokens or entire delivery URLs.
	user, err := s.stores.Users.FindByEmail(ctx, email)
	if err != nil {
		if !errors.Is(err, core.ErrUserNotFound) {
			log.Print("verification resend: user lookup failed")
		}
		return
	}
	if user.IsVerified {
		return
	}
	token, id, err := s.issueVerification(ctx, user)
	if err != nil {
		log.Print("verification resend: token issuance failed")
		return
	}
	if err := s.mailer.SendVerification(ctx, user, token); err != nil {
		log.Print("verification resend: delivery failed")
		// Delivery may have exhausted its deadline. Remove only this attempt,
		// leaving the account and any previously delivered links intact.
		cleanupCtx, stop := context.WithTimeout(context.Background(), s.syncTaskTimeout)
		defer stop()
		if err := s.stores.Verifications.DeleteByID(cleanupCtx, id); err != nil {
			log.Print("verification resend: token cleanup failed")
		}
	}
}

func (s *AuthService) ForgotPassword(ctx context.Context, cmd core.ForgotPasswordCommand) error {
	if len(cmd.Email) > maxEmailLength {
		return fmt.Errorf("%w: email too long", core.ErrInvalidInput)
	}

	email := normalizeEmail(cmd.Email)

	// Generate token and send email asynchronously to prevent timing attacks (username enumeration).
	// We must move BOTH the user lookup, DB write and the email sending to the background goroutine.
	// If the user lookup remains synchronous, an attacker can distinguish "User Found"
	// from "User Not Found" by measuring response latency.
	go func() {
		// Use a detached context with timeout for the background operation
		ctx, cancel := context.WithTimeout(context.Background(), asyncTaskTimeout)
		defer cancel()

		user, err := s.stores.Users.FindByEmail(ctx, email)
		if err != nil {
			if !errors.Is(err, core.ErrUserNotFound) {
				log.Printf("failed to find user for password reset: %v", err)
			}
			return
		}

		token, err := s.issuePasswordReset(ctx, user)
		if err != nil {
			log.Printf("failed to issue password reset token for user %s: %v", user.ID, err)
			return
		}

		if err := s.mailer.SendPasswordReset(ctx, user, token); err != nil {
			log.Printf("failed to send password reset email to user %s: %v", user.ID, err)
		}
	}()

	return nil
}

func (s *AuthService) ResetPassword(ctx context.Context, cmd core.ResetPasswordCommand) (core.UserPublic, error) {
	return s.resetPassword(ctx, cmd, nil)
}

func (s *AuthService) resetPassword(ctx context.Context, cmd core.ResetPasswordCommand, policy core.MutationPolicy) (core.UserPublic, error) {
	if len(cmd.Token) > maxTokenLength {
		// SECURITY: reject oversized tokens early to avoid hashing/DB work.
		return core.UserPublic{}, core.ErrTokenNotFound
	}
	// SECURITY: Reject oversized passwords before token hashing and DB lookup.
	// Argon2/validation cost scales with input size, and every other password
	// flow (Register, Login, InitiateEmailChange) already fails fast here; a
	// ~1MB NewPassword must not force a SHA-256 + DB round-trip first.
	if len(cmd.NewPassword) > maxPasswordLength {
		return core.UserPublic{}, fmt.Errorf("%w: password too long", core.ErrInvalidInput)
	}
	hash := security.HashToken(cmd.Token)
	token, err := s.stores.PasswordResets.FindByHash(ctx, hash)
	if err != nil {
		if errors.Is(err, core.ErrTokenNotFound) {
			return core.UserPublic{}, core.ErrTokenNotFound
		}
		return core.UserPublic{}, err
	}

	if token.ConsumedAt != nil {
		return core.UserPublic{}, core.ErrTokenConsumed
	}
	if time.Now().UTC().After(token.ExpiresAt) {
		return core.UserPublic{}, core.ErrTokenExpired
	}

	if err := validatePassword(cmd.NewPassword, s.passwordCfg); err != nil {
		return core.UserPublic{}, err
	}
	if err := checkPolicy(ctx, policy, core.MutationResetPassword, token.UserID); err != nil {
		return core.UserPublic{}, err
	}

	hashed, err := s.hasher.Hash(cmd.NewPassword)
	if err != nil {
		return core.UserPublic{}, err
	}

	now := time.Now().UTC()
	// Claim before credential/session writes. A conditional store must reject a
	// racing loser before it can overwrite the successful caller's password.
	// Outside a transaction, a later storage failure leaves the token spent.
	if err := s.stores.PasswordResets.Consume(ctx, token.ID, now); err != nil {
		return core.UserPublic{}, err
	}
	if err := s.stores.Users.UpdateFields(ctx, token.UserID, map[string]interface{}{
		"password_hash": hashed,
		"updated_at":    now,
	}); err != nil {
		return core.UserPublic{}, err
	}
	return s.finishPasswordChange(ctx, token.UserID)
}

func (s *AuthService) finishPasswordChange(ctx context.Context, userID core.ID) (core.UserPublic, error) {
	if err := s.stores.Sessions.RevokeByUser(ctx, userID); err != nil {
		return core.UserPublic{}, err
	}

	user, err := s.stores.Users.FindByID(ctx, userID)
	if err != nil {
		return core.UserPublic{}, err
	}
	return core.NewUserPublic(user), nil
}

func (s *AuthService) InitiateEmailChange(ctx context.Context, cmd core.ChangeEmailCommand) error {
	user, err := s.userWithPassword(ctx, cmd.UserID, cmd.Password)
	if err != nil {
		return err
	}

	if len(cmd.NewEmail) > maxEmailLength {
		return fmt.Errorf("%w: email too long", core.ErrInvalidInput)
	}
	newEmail := normalizeEmail(cmd.NewEmail)
	// SECURITY: Validate format at the trust boundary (same check as Register).
	// Without this, attacker-controlled strings (e.g. header newlines, missing
	// "@") would be stored as pending emails and later promoted to the user's
	// login email via ConfirmEmailChange, breaking account integrity and
	// handing malformed recipients to the SMTP sender.
	if !isValidEmail(newEmail) {
		return fmt.Errorf("%w: invalid email format", core.ErrInvalidInput)
	}
	if err := s.ensureEmailAvailable(ctx, newEmail, user.ID); err != nil {
		return err
	}

	token, err := s.issueEmailChange(ctx, user, newEmail)
	if err != nil {
		return err
	}

	// SECURITY: Send emails asynchronously to prevent blocking the request and potential DoS (held connections).
	// Use a detached context with timeout to ensure the task completes even if the request context is cancelled.
	// NOTE: Any errors during email sending are logged but not returned to the caller, meaning the client receives success even if delivery fails.
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), asyncTaskTimeout)
		defer cancel()

		// Notify the old email address about the requested change.
		if err := s.mailer.SendEmailChangeAlert(ctx, user, newEmail); err != nil {
			log.Printf("failed to send email change alert to user %s: %v", user.ID, err)
		}

		if err := s.mailer.SendEmailChange(ctx, user, newEmail, token); err != nil {
			log.Printf("failed to send email change confirmation to user %s: %v", user.ID, err)
		}
	}()

	return nil
}

func (s *AuthService) ConfirmEmailChange(ctx context.Context, cmd core.ConfirmEmailChangeCommand) (core.ChangeEmailResult, error) {
	return s.confirmEmailChange(ctx, cmd, nil)
}

func (s *AuthService) confirmEmailChange(ctx context.Context, cmd core.ConfirmEmailChangeCommand, policy core.MutationPolicy) (core.ChangeEmailResult, error) {
	if len(cmd.Token) > maxTokenLength {
		// SECURITY: reject oversized tokens early to avoid hashing/DB work.
		return core.ChangeEmailResult{}, core.ErrTokenNotFound
	}
	hash := security.HashToken(cmd.Token)
	req, err := s.stores.EmailChanges.FindByHash(ctx, hash)
	if err != nil {
		if errors.Is(err, core.ErrTokenNotFound) {
			return core.ChangeEmailResult{}, core.ErrTokenNotFound
		}
		return core.ChangeEmailResult{}, err
	}

	if req.ConsumedAt != nil {
		return core.ChangeEmailResult{}, core.ErrTokenConsumed
	}
	if time.Now().UTC().After(req.ExpiresAt) {
		return core.ChangeEmailResult{}, core.ErrTokenExpired
	}

	// SECURITY: Re-validate the stored pending email at consume time.
	// InitiateEmailChange checked format and availability when the request
	// was created, but the address can become invalid afterwards (TOCTOU):
	// another user may register it before this token is confirmed, or a
	// pending row written before format validation existed may hold a
	// malformed address. Promoting it unchecked would create duplicate
	// login identifiers or corrupt the user's email. Fail closed here.
	newEmail := normalizeEmail(req.NewEmail)
	if len(req.NewEmail) > maxEmailLength || len(newEmail) > maxEmailLength {
		return core.ChangeEmailResult{}, fmt.Errorf("%w: email too long", core.ErrInvalidInput)
	}
	if !isValidEmail(newEmail) {
		return core.ChangeEmailResult{}, fmt.Errorf("%w: invalid email format", core.ErrInvalidInput)
	}
	if err := s.ensureEmailAvailable(ctx, newEmail, req.UserID); err != nil {
		return core.ChangeEmailResult{}, err
	}
	if err := checkPolicy(ctx, policy, core.MutationConfirmEmailChange, req.UserID); err != nil {
		return core.ChangeEmailResult{}, err
	}

	now := time.Now().UTC()
	updates := map[string]interface{}{
		"email":       newEmail,
		"updated_at":  now,
		"is_verified": true,
		"verified_at": now,
	}
	if err := s.stores.Users.UpdateFields(ctx, req.UserID, updates); err != nil {
		return core.ChangeEmailResult{}, err
	}
	if err := s.stores.EmailChanges.Consume(ctx, req.ID, now); err != nil {
		return core.ChangeEmailResult{}, err
	}

	user, err := s.stores.Users.FindByID(ctx, req.UserID)
	if err != nil {
		return core.ChangeEmailResult{}, err
	}
	return core.ChangeEmailResult{User: core.NewUserPublic(user)}, nil
}

func (s *AuthService) AuthenticateSession(ctx context.Context, token string) (core.UserPublic, core.SessionPublic, error) {
	if len(token) > maxTokenLength {
		// SECURITY: reject oversized tokens early to avoid hashing/DB work,
		// consistent with VerifyEmail/ResetPassword/ConfirmEmailChange.
		// Check the raw length before trimming: this method hashes the
		// untrimmed token, so whitespace padding must not bypass the bound.
		return core.UserPublic{}, core.SessionPublic{}, core.ErrSessionNotFound
	}
	if strings.TrimSpace(token) == "" {
		return core.UserPublic{}, core.SessionPublic{}, core.ErrSessionNotFound
	}
	hash := security.HashToken(token)
	session, err := s.stores.Sessions.FindByTokenHash(ctx, hash)
	if err != nil {
		if errors.Is(err, core.ErrSessionNotFound) {
			return core.UserPublic{}, core.SessionPublic{}, core.ErrSessionNotFound
		}
		return core.UserPublic{}, core.SessionPublic{}, err
	}

	now := time.Now().UTC()
	if session.Revoked || now.After(session.ExpiresAt) {
		_ = s.stores.Sessions.Revoke(ctx, session.ID)
		return core.UserPublic{}, core.SessionPublic{}, core.ErrSessionNotFound
	}

	user, err := s.stores.Users.FindByID(ctx, session.UserID)
	if err != nil {
		return core.UserPublic{}, core.SessionPublic{}, err
	}
	return core.NewUserPublic(user), core.NewSessionPublic(session), nil
}

func (s *AuthService) Logout(ctx context.Context, token string) error {
	if len(token) > maxTokenLength {
		// SECURITY: check the raw length before trimming so whitespace-padded
		// oversized input cannot reach hashing/DB work.
		return core.ErrSessionNotFound
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return core.ErrSessionNotFound
	}
	if len(token) > maxTokenLength {
		// SECURITY: reject oversized tokens early to avoid hashing/DB work.
		return core.ErrSessionNotFound
	}
	hash := security.HashToken(token)
	session, err := s.stores.Sessions.FindByTokenHash(ctx, hash)
	if err != nil {
		if errors.Is(err, core.ErrSessionNotFound) {
			return core.ErrSessionNotFound
		}
		return err
	}

	now := time.Now().UTC()
	if session.Revoked || now.After(session.ExpiresAt) {
		_ = s.stores.Sessions.Revoke(ctx, session.ID)
		return core.ErrSessionNotFound
	}

	return s.stores.Sessions.Revoke(ctx, session.ID)
}

func (s *AuthService) createSession(ctx context.Context, userID core.ID, userAgent, ip string) (core.Session, string, error) {
	token, hash, err := s.sessionTokens.Generate()
	if err != nil {
		return core.Session{}, "", err
	}
	if len(token) > maxTokenLength {
		// SECURITY: never issue a token we would reject at authentication
		// time; fail closed instead of storing an orphaned, unusable session.
		return core.Session{}, "", fmt.Errorf("%w: session token exceeds maximum length", core.ErrTokenGeneration)
	}

	now := time.Now().UTC()
	session, err := s.stores.Sessions.Create(ctx, CreateSessionParams{
		UserID:    userID,
		TokenHash: hash,
		UserAgent: userAgent,
		IP:        ip,
		ExpiresAt: now.Add(s.sessionCfg.Length),
		CreatedAt: now,
	})
	if err != nil {
		return core.Session{}, "", err
	}
	return session, token, nil
}

func (s *AuthService) issueVerification(ctx context.Context, user core.User) (string, core.ID, error) {
	token, hash, err := s.tokenGenerator.Generate()
	if err != nil {
		return "", "", err
	}
	now := time.Now().UTC()
	record, err := s.stores.Verifications.Create(ctx, CreateVerificationParams{
		UserID:    user.ID,
		TokenHash: hash,
		ExpiresAt: now.Add(s.tokenCfg.VerificationTTL),
		CreatedAt: now,
	})
	if err != nil {
		return "", "", err
	}
	return token, record.ID, nil
}

func (s *AuthService) issuePasswordReset(ctx context.Context, user core.User) (string, error) {
	token, hash, err := s.tokenGenerator.Generate()
	if err != nil {
		return "", err
	}
	now := time.Now().UTC()
	if _, err := s.stores.PasswordResets.Create(ctx, CreatePasswordResetParams{
		UserID:    user.ID,
		TokenHash: hash,
		ExpiresAt: now.Add(s.tokenCfg.ResetTTL),
		CreatedAt: now,
	}); err != nil {
		return "", err
	}
	return token, nil
}

func (s *AuthService) issueEmailChange(ctx context.Context, user core.User, newEmail string) (string, error) {
	token, hash, err := s.tokenGenerator.Generate()
	if err != nil {
		return "", err
	}
	now := time.Now().UTC()
	if _, err := s.stores.EmailChanges.Create(ctx, CreateEmailChangeParams{
		UserID:    user.ID,
		NewEmail:  newEmail,
		TokenHash: hash,
		ExpiresAt: now.Add(s.tokenCfg.EmailChangeTTL),
		CreatedAt: now,
	}); err != nil {
		return "", err
	}
	return token, nil
}

func (s *AuthService) ensureEmailAvailable(ctx context.Context, email string, exclude core.ID) error {
	if email == "" {
		return fmt.Errorf("%w: email is required", core.ErrInvalidInput)
	}
	user, err := s.stores.Users.FindByEmail(ctx, email)
	if err != nil {
		if errors.Is(err, core.ErrUserNotFound) {
			return nil
		}
		return err
	}
	if exclude != "" && user.ID == exclude {
		return nil
	}
	return core.ErrEmailExists
}

func (s *AuthService) ensureUsernameAvailable(ctx context.Context, username string, exclude core.ID) error {
	if username == "" {
		return fmt.Errorf("%w: username is required", core.ErrInvalidInput)
	}
	user, err := s.stores.Users.FindByUsername(ctx, username)
	if err != nil {
		if errors.Is(err, core.ErrUserNotFound) {
			return nil
		}
		return err
	}
	if exclude != "" && user.ID == exclude {
		return nil
	}
	return core.ErrUsernameExists
}

func normalizeEmail(email string) string {
	return strings.TrimSpace(strings.ToLower(email))
}

func isValidEmail(email string) bool {
	// basic structure check
	if !strings.Contains(email, "@") {
		return false
	}
	// ParseAddress follows RFC 5322, which is generous.
	// We want to ensure it parses correctly at minimum.
	addr, err := mail.ParseAddress(email)
	if err != nil {
		return false
	}
	// Ensure the parsed address matches the input (disallow "Alice <alice@example.com>")
	return addr.Address == email
}

func validatePassword(password string, cfg config.Password) error {
	if len(password) > maxPasswordLength {
		return fmt.Errorf("%w: password too long", core.ErrInvalidInput)
	}

	if !cfg.Validation {
		return nil
	}

	if len(password) < cfg.MinLength {
		return fmt.Errorf("%w: password must be at least %d characters", core.ErrInvalidInput, cfg.MinLength)
	}

	if !cfg.RequireUppercase && !cfg.RequireLowercase && !cfg.RequireNumber && !cfg.RequireSpecial {
		return nil
	}

	var (
		hasUpper   bool
		hasLower   bool
		hasNumber  bool
		hasSpecial bool
	)

	for _, r := range password {
		if unicode.IsUpper(r) {
			hasUpper = true
		} else if unicode.IsLower(r) {
			hasLower = true
		} else if unicode.IsDigit(r) {
			hasNumber = true
		} else if unicode.IsPunct(r) || unicode.IsSymbol(r) {
			hasSpecial = true
		}
	}

	if cfg.RequireUppercase && !hasUpper {
		return fmt.Errorf("%w: password must contain at least one uppercase letter", core.ErrInvalidInput)
	}
	if cfg.RequireLowercase && !hasLower {
		return fmt.Errorf("%w: password must contain at least one lowercase letter", core.ErrInvalidInput)
	}
	if cfg.RequireNumber && !hasNumber {
		return fmt.Errorf("%w: password must contain at least one number", core.ErrInvalidInput)
	}
	if cfg.RequireSpecial && !hasSpecial {
		return fmt.Errorf("%w: password must contain at least one special character", core.ErrInvalidInput)
	}

	return nil
}

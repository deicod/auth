package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/deicod/auth"
	"github.com/deicod/auth/config"
	"github.com/deicod/auth/core"
	"github.com/deicod/auth/internal/authtest"
)

const (
	changeBody    = `{"current_password":"old-secret","new_password":"new-secret"}`
	resendBody    = `{"email":"private@example.com"}`
	sessionHeader = "Bearer session-secret"
)

func accountRequest(t *testing.T, handler http.HandlerFunc, body, header string, status int) string {
	t.Helper()
	req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
	req.Header.Set("Authorization", header)
	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)
	if rr.Code != status || !json.Valid(rr.Body.Bytes()) {
		t.Fatalf("expected JSON with %d, got status %d", status, rr.Code)
	}
	for key, want := range map[string]string{
		"Content-Type": "application/json", "Cache-Control": "no-store",
		"Pragma": "no-cache", "X-Content-Type-Options": "nosniff",
	} {
		if got := rr.Header().Get(key); got != want {
			t.Errorf("%s = %q, want %q", key, got, want)
		}
	}
	return rr.Body.String()
}

func captureAccountLogs(t *testing.T) *bytes.Buffer {
	t.Helper()
	var logs bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	return &logs
}

func TestResendVerificationEmailHandler(t *testing.T) {
	logs := captureAccountLogs(t)
	for _, err := range []error{nil, core.ErrUserNotFound, errors.New("delivery-token-secret")} {
		svc := &fakeService{resendErr: err}
		resend := New(svc).ResendVerificationEmail()
		response := accountRequest(t, resend, resendBody, "", http.StatusAccepted)
		if strings.TrimSpace(response) != `{"status":"email_sent"}` || svc.resendCmd.Email != "private@example.com" {
			t.Fatal("unexpected response or resend command")
		}
	}
	if !strings.Contains(logs.String(), "resend_verification_email_requested") ||
		strings.Contains(logs.String(), "private@example.com") || strings.Contains(logs.String(), "delivery-token-secret") {
		t.Fatal("missing or unsafe resend audit event")
	}
	svc := &fakeService{}
	resend := New(svc).ResendVerificationEmail()
	for _, body := range []string{"{", `{"token":"x"}`, `{"email":42}`, `{"email":"` + strings.Repeat("x", core.MaxEmailLength+1) + `"}`} {
		accountRequest(t, resend, body, "", http.StatusBadRequest)
	}
	if svc.resendCmd.Email != "" {
		t.Fatal("invalid request reached the service")
	}
	accountRequest(t, resend, resendBody+"{}", "", http.StatusBadRequest)
	accountRequest(t, New(svc).ResendVerificationEmail(), `{"email":"invalid"}`, "", http.StatusAccepted)
}

func TestChangePasswordHandler(t *testing.T) {
	secretErr := errors.New("dependency-secret")
	for _, tc := range []struct {
		name, body, header string
		authErr, changeErr error
		status             int
		called             bool
	}{
		{"success", changeBody, sessionHeader, nil, nil, 200, true},
		{"missing auth", "{", "", nil, nil, 401, false},
		{"oversized auth", changeBody, "Bearer " + strings.Repeat("a", core.MaxTokenLength+1), nil, nil, 401, false},
		{"invalid session", "{", sessionHeader, core.ErrSessionNotFound, nil, 401, false},
		{"auth failure", changeBody, sessionHeader, secretErr, nil, 500, false},
		{"malformed", "{", sessionHeader, nil, nil, 400, false},
		{"trailing data", changeBody + `{"user_id":"other"}`, sessionHeader, nil, nil, 400, false},
		{"body limit", changeBody + strings.Repeat(" ", maxBodySize), sessionHeader, nil, nil, 400, false},
		{"missing current", `{"new_password":"new-secret"}`, sessionHeader, nil, nil, 400, false},
		{"missing new", `{"current_password":"old-secret"}`, sessionHeader, nil, nil, 400, false},
		{"spoofed identity", `{"user_id":"other","current_password":"old-secret","new_password":"new-secret"}`, sessionHeader, nil, nil, 400, false},
		{"wrong password", changeBody, sessionHeader, nil, fmt.Errorf("old-secret: %w", core.ErrInvalidCredentials), 401, true},
		{"weak password", changeBody, sessionHeader, nil, fmt.Errorf("new-secret: %w", core.ErrInvalidInput), 400, true},
		{"write failure", changeBody, sessionHeader, nil, secretErr, 500, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs := captureAccountLogs(t)
			svc := &fakeService{
				meUser: core.UserPublic{ID: "authenticated"}, meErr: tc.authErr, changeErr: tc.changeErr,
				changeRes: core.UserPublic{ID: "authenticated", Username: "alice"},
			}
			response := accountRequest(t, New(svc).ChangePassword(), tc.body, tc.header, tc.status)
			if tc.header == sessionHeader && svc.meToken != "session-secret" || tc.header != sessionHeader && svc.meToken != "" {
				t.Fatal("unexpected session authentication")
			}
			var want core.ChangePasswordCommand
			if tc.called {
				want = core.ChangePasswordCommand{UserID: svc.meUser.ID, CurrentPassword: "old-secret", NewPassword: "new-secret"}
			}
			if svc.changeCmd != want {
				t.Fatal("unexpected change command")
			}
			if tc.status == http.StatusOK {
				var got core.UserPublic
				if err := json.Unmarshal([]byte(response), &got); err != nil || got != svc.changeRes || !strings.Contains(logs.String(), "change_password_success") {
					t.Fatal("missing public user or success audit event")
				}
			}
			for _, secret := range []string{"old-secret", "new-secret", "session-secret", "dependency-secret", "password_hash"} {
				if strings.Contains(response+logs.String(), secret) {
					t.Fatal("sensitive data in response or logs")
				}
			}
		})
	}
}

func TestAccountHandlersWithManagementFactory(t *testing.T) {
	cfg := auth.DefaultConfig()
	cfg.Backend = auth.BackendSQLite
	cfg.Sqlite.DSN = ":memory:"
	cfg.Sqlite.MaxOpenConns = 1
	cfg.Argon2 = config.Argon2{Time: 1, Memory: 1024, Threads: 1, KeyLen: 32}
	mailer := authtest.NewVerificationSender()
	svc, err := auth.NewManagementServiceWithMailer(t.Context(), cfg, mailer)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = svc.Close(context.Background()) })
	user, err := svc.Register(t.Context(), core.RegisterCommand{Email: "private@example.com", Username: "alice", Password: "old-secret"})
	if err != nil {
		t.Fatal(err)
	}
	mailer.Next(t)
	h := New(svc)
	accountRequest(t, h.ResendVerificationEmail(), resendBody, "", http.StatusAccepted)
	accountRequest(t, h.VerifyEmail(), fmt.Sprintf(`{"token":%q}`, mailer.Next(t)), "", http.StatusOK)
	header := "Bearer " + user.Token
	response := accountRequest(t, h.ChangePassword(), changeBody, header, http.StatusOK)
	var got core.UserPublic
	if err := json.Unmarshal([]byte(response), &got); err != nil || got.ID != user.User.ID || !got.IsVerified {
		t.Fatal("password change did not return the verified user")
	}
	accountRequest(t, h.ChangePassword(), changeBody, header, http.StatusUnauthorized)
	accountRequest(t, h.Login(), `{"email":"private@example.com","password":"new-secret"}`, "", http.StatusOK)
}

func TestOptionalAccountHandlersAndLimits(t *testing.T) {
	svc := &fakeService{meUser: core.UserPublic{ID: "alice"}}
	legacy := struct{ auth.Service }{svc}
	onlyResend := struct {
		auth.Service
		verificationResender
	}{svc, svc}
	onlyChange := struct {
		auth.Service
		passwordChanger
	}{svc, svc}
	for _, tc := range []struct {
		service        auth.Service
		resend, change int
	}{
		{legacy, 501, 501}, {onlyResend, 202, 501}, {onlyChange, 501, 200},
	} {
		h := New(tc.service)
		accountRequest(t, h.ResendVerificationEmail(), resendBody, "", tc.resend)
		accountRequest(t, h.ChangePassword(), changeBody, sessionHeader, tc.change)
		accountRequest(t, h.Me(), "", sessionHeader, http.StatusOK)
	}

	h := New(svc)
	for i := 0; i < loginRateLimit; i++ {
		accountRequest(t, h.ResendVerificationEmail(), resendBody, "", http.StatusAccepted)
		accountRequest(t, h.ChangePassword(), changeBody, sessionHeader, http.StatusOK)
	}
	accountRequest(t, h.ResendVerificationEmail(), resendBody, "", http.StatusTooManyRequests)
	accountRequest(t, h.ChangePassword(), changeBody, sessionHeader, http.StatusTooManyRequests)
	accountRequest(t, h.ForgotPassword(), resendBody, "", http.StatusAccepted)
	accountRequest(t, h.ResetPassword(), `{"token":"reset","new_password":"password"}`, "", http.StatusOK)
}

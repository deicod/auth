package handlers

import (
	"context"
	"errors"
	"log/slog"
	"net/http"

	"github.com/deicod/auth/core"
)

type verificationResender interface {
	ResendVerificationEmail(context.Context, core.ResendVerificationEmailCommand) error
}

type passwordChanger interface {
	ChangePassword(context.Context, core.ChangePasswordCommand) (core.UserPublic, error)
}

// ResendVerificationEmail accepts a request without reporting account state
// or whether a message was delivered.
func (h *AuthHandlers) ResendVerificationEmail() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if h.resender == nil {
			writeJSONError(w, http.StatusNotImplemented, errors.New("verification resend unavailable"))
			return
		}
		ip := h.clientIP(r)
		if !h.checkRateLimit(ip, "resend_verification_email", loginRateLimit, loginRateWindow) {
			writeJSONError(w, http.StatusTooManyRequests, errors.New("too many requests"))
			return
		}
		var req struct {
			Email string `json:"email"`
		}
		if err := decodeJSONBody(w, r, &req, true); err != nil || len(req.Email) > core.MaxEmailLength {
			writeJSONError(w, http.StatusBadRequest, core.ErrInvalidInput)
			return
		}
		// Even a custom service's error must not disclose account state.
		if err := h.resender.ResendVerificationEmail(r.Context(), core.ResendVerificationEmailCommand{Email: req.Email}); err != nil {
			slog.Warn("security_event", "action", "resend_verification_email_failed", "ip", ip)
		}
		slog.Info("security_event", "action", "resend_verification_email_requested", "ip", ip)
		respondJSON(w, http.StatusAccepted, map[string]string{"status": "email_sent"})
	}
}

// ChangePassword authenticates the bearer session before accepting a current
// and new password. A successful response requires the client to log in again.
func (h *AuthHandlers) ChangePassword() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if h.changer == nil {
			writeJSONError(w, http.StatusNotImplemented, errors.New("password change unavailable"))
			return
		}
		ip := h.clientIP(r)
		if !h.checkRateLimit(ip, "change_password", loginRateLimit, loginRateWindow) {
			writeJSONError(w, http.StatusTooManyRequests, errors.New("too many requests"))
			return
		}
		token, ok := bearerToken(r.Header.Get("Authorization"))
		if !ok {
			writeJSONError(w, http.StatusUnauthorized, errors.New("missing bearer token"))
			return
		}
		user, _, err := h.svc.AuthenticateSession(r.Context(), token)
		if err == nil && user.ID == "" {
			err = core.ErrSessionNotFound
		}
		if err != nil {
			slog.Warn("security_event", "action", "change_password_auth_failed", "ip", ip)
			writePasswordChangeError(w, err)
			return
		}
		var req struct {
			CurrentPassword string `json:"current_password"`
			NewPassword     string `json:"new_password"`
		}
		if err := decodeJSONBody(w, r, &req, true); err != nil || req.CurrentPassword == "" || req.NewPassword == "" {
			writeJSONError(w, http.StatusBadRequest, core.ErrInvalidInput)
			return
		}
		result, err := h.changer.ChangePassword(r.Context(), core.ChangePasswordCommand{
			UserID:          user.ID,
			CurrentPassword: req.CurrentPassword,
			NewPassword:     req.NewPassword,
		})
		if err != nil {
			slog.Warn("security_event", "action", "change_password_failed", "ip", ip, "user_id", truncateLog(string(user.ID)))
			writePasswordChangeError(w, err)
			return
		}
		slog.Info("security_event", "action", "change_password_success", "ip", ip, "user_id", truncateLog(string(user.ID)))
		respondJSON(w, http.StatusOK, result)
	}
}

// Never echo or log arbitrary error text from credentials or session handling.
func writePasswordChangeError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, core.ErrInvalidInput):
		writeJSONError(w, http.StatusBadRequest, core.ErrInvalidInput)
	case errors.Is(err, core.ErrInvalidCredentials), errors.Is(err, core.ErrSessionNotFound), errors.Is(err, core.ErrUserNotFound):
		writeJSONError(w, http.StatusUnauthorized, core.ErrInvalidCredentials)
	default:
		writeJSONError(w, http.StatusInternalServerError, errors.New("internal server error"))
	}
}

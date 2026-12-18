// SPDX-License-Identifier: AGPL-3.0-or-later

package api

import (
	"encoding/base64"
	"errors"
	"net/http"

	qrcode "github.com/skip2/go-qrcode"

	"github.com/brendan4linux/webux-vanguard/internal/auth"
)

// GET /api/auth/state — what the login screen should show.
func (s *Server) authState(w http.ResponseWriter, r *http.Request) {
	sess, op, err := s.Auth.Lookup(tokenFrom(r))
	if err != nil {
		n, _ := s.Auth.CountOperators()
		pam := s.Auth.PAM != nil
		writeJSON(w, 200, map[string]any{"stage": "none", "setup_required": n == 0 && !pam, "pam": pam})
		return
	}
	resp := map[string]any{"stage": sess.Stage, "username": op.Username}
	if sess.Stage == auth.StagePassword {
		for k, v := range s.mfaState(op) {
			resp[k] = v
		}
	} else {
		resp["operator"] = op
	}
	writeJSON(w, 200, resp)
}

// POST /api/auth/login — step 1: username + password.
func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if !s.loginLimiter.Allow(ip) {
		s.Audit.Record("-", "login", "", "rate limited", ip, false)
		writeError(w, http.StatusTooManyRequests, "too many login attempts; try again later")
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if !decode(w, r, &req) {
		return
	}
	op, err := s.Auth.Authenticate(req.Username, req.Password)
	if err != nil {
		reason := err.Error()
		if !errors.Is(err, auth.ErrInvalidCredentials) && !errors.Is(err, auth.ErrLocked) &&
			!errors.Is(err, auth.ErrDisabled) && !errors.Is(err, auth.ErrNotInGroup) {
			reason = "internal error"
		}
		s.Audit.Record(req.Username, "login.password", "", reason, ip, false)
		// One message for every failure so responses don't reveal which
		// usernames exist or are locked; the audit log has the real reason.
		writeError(w, http.StatusUnauthorized, "invalid username or password")
		return
	}
	if old := tokenFrom(r); old != "" {
		if sess, _, err := s.Auth.Lookup(old); err == nil {
			s.Auth.DeleteSession(sess.TokenHash)
		}
	}
	tok, _, err := s.Auth.NewSession(op.ID, auth.StagePassword, ip, r.UserAgent())
	if err != nil {
		writeError(w, 500, "could not create session")
		return
	}
	s.setSessionCookie(w, tok)
	st := s.mfaState(op)
	via := "2FA"
	if n, ok := st["idp_name"].(string); ok {
		via = n + " sign-in"
	}
	detail := "password accepted; awaiting " + via
	if op.Source == auth.SourcePAM {
		detail = "PAM accepted, group " + s.Auth.PAM.Group + " ok, role " + op.Role + "; awaiting " + via
	}
	s.Audit.Record(op.Username, "login.password", "", detail, ip, true)
	st["stage"] = auth.StagePassword
	writeJSON(w, 200, st)
}

// promote swaps a pending session for a brand-new full one (new token, so a
// token observed before 2FA is worthless afterwards).
func (s *Server) promote(w http.ResponseWriter, r *http.Request) bool {
	sess, op := sessionFrom(r), operatorFrom(r)
	s.Auth.DeleteSession(sess.TokenHash)
	tok, _, err := s.Auth.NewSession(op.ID, auth.StageFull, clientIP(r), r.UserAgent())
	if err != nil {
		writeError(w, 500, "could not create session")
		return false
	}
	s.setSessionCookie(w, tok)
	return true
}

func (s *Server) mfaFailed(w http.ResponseWriter, r *http.Request, action, msg string) {
	op := operatorFrom(r)
	s.Audit.Record(op.Username, action, "", msg, clientIP(r), false)
	if !s.Auth.RecordMFAFailure(sessionFrom(r)) {
		s.clearSessionCookie(w)
		writeError(w, http.StatusUnauthorized, "too many incorrect codes; sign in again")
		return
	}
	writeError(w, http.StatusUnauthorized, msg)
}

// POST /api/auth/2fa/verify — step 2: TOTP or recovery code.
func (s *Server) verify2FA(w http.ResponseWriter, r *http.Request) {
	op := operatorFrom(r)
	if !s.mfaLimiter.Allow(clientIP(r)) {
		writeError(w, http.StatusTooManyRequests, "too many attempts; try again later")
		return
	}
	if !s.requireTOTPMethod(w, r) {
		return
	}
	if !op.TOTPEnabled {
		writeError(w, http.StatusConflict, "2FA enrolment required")
		return
	}
	var req struct {
		Code string `json:"code"`
	}
	if !decode(w, r, &req) {
		return
	}
	method, ok, err := s.Auth.VerifySecondFactor(op.ID, req.Code)
	if err != nil {
		writeError(w, 500, "verification failed")
		return
	}
	if !ok {
		s.mfaFailed(w, r, "login."+method, "invalid code")
		return
	}
	if !s.promote(w, r) {
		return
	}
	resp := map[string]any{"stage": auth.StageFull}
	detail := "signed in with authenticator code"
	if method == "recovery" {
		left, _ := s.Auth.RecoveryCodesRemaining(op.ID)
		resp["recovery_codes_remaining"] = left
		detail = "signed in with a recovery code"
	}
	s.Audit.Record(op.Username, "login."+method, "", detail, clientIP(r), true)
	writeJSON(w, 200, resp)
}

// POST /api/auth/2fa/enrol/begin — new TOTP secret + QR code.
func (s *Server) beginEnrol(w http.ResponseWriter, r *http.Request) {
	op := operatorFrom(r)
	if !s.requireTOTPMethod(w, r) {
		return
	}
	if op.TOTPEnabled {
		writeError(w, http.StatusConflict, "2FA is already enabled")
		return
	}
	secret, err := s.Auth.BeginTOTPEnrolment(op.ID)
	if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	uri := auth.TOTPURI(secret, op.Username)
	png, err := qrcode.Encode(uri, qrcode.Medium, 240)
	if err != nil {
		writeError(w, 500, "could not render QR code")
		return
	}
	s.Audit.Record(op.Username, "2fa.enrol.begin", "", "", clientIP(r), true)
	writeJSON(w, 200, map[string]string{
		"secret": auth.TOTPSecretBase32(secret),
		"uri":    uri,
		"qr":     "data:image/png;base64," + base64.StdEncoding.EncodeToString(png),
	})
}

// POST /api/auth/2fa/enrol/confirm — first code proves the app is set up.
func (s *Server) confirmEnrol(w http.ResponseWriter, r *http.Request) {
	op := operatorFrom(r)
	if !s.requireTOTPMethod(w, r) {
		return
	}
	if op.TOTPEnabled {
		writeError(w, http.StatusConflict, "2FA is already enabled")
		return
	}
	var req struct {
		Code string `json:"code"`
	}
	if !decode(w, r, &req) {
		return
	}
	codes, err := s.Auth.ConfirmTOTPEnrolment(op.ID, req.Code)
	if err != nil {
		s.mfaFailed(w, r, "2fa.enrol.confirm", err.Error())
		return
	}
	if !s.promote(w, r) {
		return
	}
	s.Audit.Record(op.Username, "2fa.enrol.confirm", "", "2FA enabled; signed in", clientIP(r), true)
	writeJSON(w, 200, map[string]any{"stage": auth.StageFull, "recovery_codes": codes})
}

// POST /api/auth/logout
func (s *Server) logout(w http.ResponseWriter, r *http.Request) {
	if sess, op, err := s.Auth.Lookup(tokenFrom(r)); err == nil {
		s.Auth.DeleteSession(sess.TokenHash)
		s.Audit.Record(op.Username, "logout", "", "", clientIP(r), true)
	}
	s.clearSessionCookie(w)
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// GET /api/me
func (s *Server) me(w http.ResponseWriter, r *http.Request) {
	op := operatorFrom(r)
	left, _ := s.Auth.RecoveryCodesRemaining(op.ID)
	writeJSON(w, 200, map[string]any{"operator": op, "recovery_codes_remaining": left})
}

// POST /api/me/password
func (s *Server) changePassword(w http.ResponseWriter, r *http.Request) {
	op, sess := operatorFrom(r), sessionFrom(r)
	var req struct {
		Current string `json:"current"`
		New     string `json:"new"`
	}
	if !decode(w, r, &req) {
		return
	}
	if err := s.Auth.ChangePassword(op.ID, req.Current, req.New, sess.TokenHash); err != nil {
		s.Audit.Record(op.Username, "password.change", "", err.Error(), clientIP(r), false)
		if errors.Is(err, auth.ErrInvalidCredentials) {
			writeError(w, 400, "current password is incorrect")
			return
		}
		if errors.Is(err, auth.ErrHostManaged) {
			writeError(w, 409, err.Error())
			return
		}
		writeError(w, 400, err.Error())
		return
	}
	s.Audit.Record(op.Username, "password.change", "", "other sessions signed out", clientIP(r), true)
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// POST /api/me/recovery-codes — step-up: requires a current TOTP code.
func (s *Server) regenRecoveryCodes(w http.ResponseWriter, r *http.Request) {
	op := operatorFrom(r)
	if !s.mfaLimiter.Allow(clientIP(r)) {
		writeError(w, http.StatusTooManyRequests, "too many attempts; try again later")
		return
	}
	var req struct {
		Code string `json:"code"`
	}
	if !decode(w, r, &req) {
		return
	}
	if auth.LooksLikeRecoveryCode(req.Code) {
		writeError(w, 400, "enter a code from your authenticator app")
		return
	}
	if _, ok, err := s.Auth.VerifySecondFactor(op.ID, req.Code); err != nil || !ok {
		s.Audit.Record(op.Username, "2fa.recovery.regenerate", "", "invalid code", clientIP(r), false)
		writeError(w, 400, "invalid authenticator code")
		return
	}
	codes, err := s.Auth.RegenerateRecoveryCodes(op.ID)
	if err != nil {
		writeError(w, 500, "could not generate codes")
		return
	}
	s.Audit.Record(op.Username, "2fa.recovery.regenerate", "", "", clientIP(r), true)
	writeJSON(w, 200, map[string]any{"recovery_codes": codes})
}

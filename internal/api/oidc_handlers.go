// SPDX-License-Identifier: AGPL-3.0-or-later

package api

import (
	"net/http"
	"net/url"
	"strings"

	"github.com/brendan4linux/webux-vanguard/internal/auth"
	"github.com/brendan4linux/webux-vanguard/internal/settings"
)

const oidcCallbackPath = "/api/auth/oidc/callback"

// secondFactor says how an operator completes sign-in: "totp" (Vanguard's
// own authenticator codes) or the external provider ("okta" / "google"),
// with the identity that provider must return. Operators with no linked
// identity keep using TOTP, so turning on an IdP never locks anyone out.
func (s *Server) secondFactor(op *auth.Operator) (method, email string) {
	if s.Settings == nil {
		return "totp", ""
	}
	m := s.Settings.MFA()
	if m.Active() == nil {
		return "totp", ""
	}
	email = op.IdPEmail
	if email == "" && m.EmailDomain != "" {
		email = strings.ToLower(op.Username) + "@" + m.EmailDomain
	}
	if email == "" {
		return "totp", ""
	}
	return m.Provider, email
}

// mfaState is the part of /auth/state and /auth/login that tells the login
// screen which second step to show.
func (s *Server) mfaState(op *auth.Operator) map[string]any {
	method, email := s.secondFactor(op)
	out := map[string]any{"mfa_method": method, "needs_enrolment": method == "totp" && !op.TOTPEnabled}
	if method != "totp" {
		out["idp_name"] = settings.ProviderName(method)
		out["idp_email"] = email
	}
	return out
}

// requireTOTPMethod stops the TOTP endpoints from being used as a way round
// an external provider the operator is bound to.
func (s *Server) requireTOTPMethod(w http.ResponseWriter, r *http.Request) bool {
	if method, _ := s.secondFactor(operatorFrom(r)); method != "totp" {
		writeError(w, http.StatusConflict, "sign in with "+settings.ProviderName(method)+" to finish")
		return false
	}
	return true
}

func (s *Server) redirectURL(r *http.Request, m settings.MFA) string {
	base := m.PublicURL
	if base == "" {
		base = "https://" + r.Host
	}
	return base + oidcCallbackPath
}

// POST /api/auth/oidc/start — password stage → URL of the IdP.
func (s *Server) oidcStart(w http.ResponseWriter, r *http.Request) {
	op, sess := operatorFrom(r), sessionFrom(r)
	if !s.mfaLimiter.Allow(clientIP(r)) {
		writeError(w, http.StatusTooManyRequests, "too many attempts; try again later")
		return
	}
	method, email := s.secondFactor(op)
	if method == "totp" {
		writeError(w, http.StatusConflict, "this account uses authenticator codes")
		return
	}
	m := s.Settings.MFA()
	idp := m.Active()
	link, err := s.OIDC.Begin(r.Context(), auth.OIDCRequest{
		SessionHash: sess.TokenHash, OperatorID: op.ID, Expected: email, Provider: method,
		Issuer: m.IssuerURL(), ClientID: idp.ClientID, ClientSecret: idp.Secret(),
		HostedDomain: idp.HostedDomain, RedirectURL: s.redirectURL(r, m),
	})
	if err != nil {
		s.Audit.Record(op.Username, "login."+method, "", err.Error(), clientIP(r), false)
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, 200, map[string]string{"url": link})
}

// GET /api/auth/oidc/callback — the IdP sends the browser here. No session
// cookie arrives (cross-site redirect + SameSite=Strict), so the flow state
// says which session this is for; the SPA then calls /complete.
func (s *Server) oidcCallback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	back := func(params string) {
		http.Redirect(w, r, "/#/?"+params, http.StatusSeeOther)
	}
	if e := q.Get("error"); e != "" {
		msg := q.Get("error_description")
		if msg == "" {
			msg = e
		}
		if len(msg) > 200 {
			msg = msg[:200]
		}
		s.Audit.Record("-", "login.idp", "", "identity provider: "+msg, clientIP(r), false)
		back("oidc_error=" + url.QueryEscape("The identity provider said: "+msg))
		return
	}
	res, err := s.OIDC.Callback(r.Context(), q.Get("state"), q.Get("code"))
	if err != nil {
		who := "-"
		if res != nil {
			if op, e := s.Auth.GetOperator(res.OperatorID); e == nil {
				who = op.Username
			}
		}
		detail := err.Error()
		if res != nil && res.Email != "" {
			detail += " (signed in as " + res.Email + ")"
		}
		s.Audit.Record(who, "login.idp", "", detail, clientIP(r), false)
		back("oidc_error=" + url.QueryEscape(err.Error()))
		return
	}
	back("oidc=ok")
}

// POST /api/auth/oidc/complete — claims the verified result for this
// session and upgrades it.
func (s *Server) oidcComplete(w http.ResponseWriter, r *http.Request) {
	op, sess := operatorFrom(r), sessionFrom(r)
	email, provider, ok := s.OIDC.Complete(sess.TokenHash, op.ID)
	if !ok {
		s.mfaFailed(w, r, "login.idp", "no completed identity provider sign-in for this session")
		return
	}
	if method, want := s.secondFactor(op); method != provider || !strings.EqualFold(want, email) {
		// Settings or the operator's linked identity changed mid-flow.
		s.mfaFailed(w, r, "login.idp", "identity provider settings changed during sign-in")
		return
	}
	if !s.promote(w, r) {
		return
	}
	s.Audit.Record(op.Username, "login."+provider, "", "signed in with "+settings.ProviderName(provider)+" as "+email, clientIP(r), true)
	writeJSON(w, 200, map[string]any{"stage": auth.StageFull})
}

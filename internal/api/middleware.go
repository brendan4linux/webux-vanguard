// SPDX-License-Identifier: AGPL-3.0-or-later

package api

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"strings"

	"github.com/brendan4linux/webux-vanguard/internal/auth"
)

// The __Host- prefix makes browsers insist on Secure, Path=/ and no Domain,
// so the cookie can't be set or shadowed by a sibling subdomain.
const sessionCookie = "__Host-vanguard_session"

type ctxKey int

const (
	ctxSession ctxKey = iota
	ctxOperator
)

func sessionFrom(r *http.Request) *auth.Session {
	s, _ := r.Context().Value(ctxSession).(*auth.Session)
	return s
}

func operatorFrom(r *http.Request) *auth.Operator {
	o, _ := r.Context().Value(ctxOperator).(*auth.Operator)
	return o
}

// clientIP uses the TCP peer address only. X-Forwarded-For is deliberately
// ignored: Vanguard is expected to be reached directly, not via a proxy.
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return false
	}
	return true
}

// securityHeaders applies a strict CSP and the usual hardening headers.
func securityHeaders(next http.Handler) http.Handler {
	csp := strings.Join([]string{
		"default-src 'self'",
		"script-src 'self'",
		"style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
		"font-src 'self' https://fonts.gstatic.com",
		"img-src 'self' data:",
		"connect-src 'self'",
		"frame-ancestors 'none'",
		"base-uri 'none'",
		"form-action 'self'",
	}, "; ")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		h.Set("Strict-Transport-Security", "max-age=31536000")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			h.Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

// csrfGuard requires a custom header on every state-changing request (a
// cross-site form or fetch without CORS can't set one) and, when the browser
// sends Origin, that it matches this host. SameSite=Strict on the session
// cookie is the second layer.
func csrfGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodGet, http.MethodHead, http.MethodOptions:
			next.ServeHTTP(w, r)
			return
		}
		if r.Header.Get("X-Requested-With") != "vanguard" {
			writeError(w, http.StatusForbidden, "missing X-Requested-With header")
			return
		}
		if o := r.Header.Get("Origin"); o != "" && o != "https://"+r.Host {
			writeError(w, http.StatusForbidden, "cross-origin request refused")
			return
		}
		limit := int64(64 << 10)
		switch r.URL.Path {
		case "/api/nodes/import/parse":
			limit = maxImportBytes + 64<<10 // file upload
		case "/api/nodes/bulk":
			limit = 1 << 20 // up to 1000 servers
		}
		if strings.HasPrefix(r.URL.Path, "/api/nodes/") && strings.Contains(r.URL.Path, "/remote/") {
			limit = 2 << 20 // webserver configs, crontabs
		}
		r.Body = http.MaxBytesReader(w, r.Body, limit)
		next.ServeHTTP(w, r)
	})
}

func (s *Server) setSessionCookie(w http.ResponseWriter, tok string) {
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: tok, Path: "/",
		HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode,
	})
}

func (s *Server) clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode,
	})
}

func tokenFrom(r *http.Request) string {
	c, err := r.Cookie(sessionCookie)
	if err != nil {
		return ""
	}
	return c.Value
}

// requireStage admits only sessions at exactly the given stage.
func (s *Server) requireStage(stage string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			sess, op, err := s.Auth.Lookup(tokenFrom(r))
			if err != nil {
				s.clearSessionCookie(w)
				writeError(w, http.StatusUnauthorized, "unauthorized")
				return
			}
			if sess.Stage != stage {
				if stage == auth.StageFull {
					writeError(w, http.StatusUnauthorized, "two-factor authentication required")
				} else {
					writeError(w, http.StatusConflict, "already signed in")
				}
				return
			}
			ctx := context.WithValue(r.Context(), ctxSession, sess)
			ctx = context.WithValue(ctx, ctxOperator, op)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

func requireAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if op := operatorFrom(r); op == nil || op.Role != auth.RoleAdmin {
			writeError(w, http.StatusForbidden, "admin role required")
			return
		}
		next.ServeHTTP(w, r)
	})
}

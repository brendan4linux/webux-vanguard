// SPDX-License-Identifier: AGPL-3.0-or-later

// Package api is Vanguard's HTTP layer: JSON API under /api plus the
// embedded Svelte SPA.
package api

import (
	"io/fs"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"

	"github.com/brendan4linux/webux-vanguard/internal/audit"
	"github.com/brendan4linux/webux-vanguard/internal/auth"
	"github.com/brendan4linux/webux-vanguard/internal/nodes"
	"github.com/brendan4linux/webux-vanguard/internal/settings"
)

// Server bundles dependencies for handlers.
type Server struct {
	Auth     *auth.Service
	Audit    *audit.Log
	Nodes    *nodes.Store
	Poller   *nodes.Poller
	Remote   *nodes.Remote
	Jobs     *nodes.JobRunner
	Settings *settings.Store
	OIDC     *auth.OIDC
	WebFS    fs.FS
	Version  string

	loginLimiter *auth.RateLimiter
	mfaLimiter   *auth.RateLimiter
}

// Handler builds the full HTTP handler.
func (s *Server) Handler() http.Handler {
	s.loginLimiter = auth.NewRateLimiter(10, 15*time.Minute)
	s.mfaLimiter = auth.NewRateLimiter(20, 15*time.Minute)

	r := chi.NewRouter()
	r.Use(middleware.Recoverer)
	r.Use(securityHeaders)

	r.Route("/api", func(r chi.Router) {
		r.Use(csrfGuard)

		r.Get("/version", func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, 200, map[string]string{"version": s.Version})
		})

		// ── Authentication ──
		r.Get("/auth/state", s.authState)
		r.Post("/auth/login", s.login)
		r.Post("/auth/logout", s.logout)
		r.Get("/auth/oidc/callback", s.oidcCallback)
		r.Group(func(r chi.Router) {
			r.Use(s.requireStage(auth.StagePassword))
			r.Post("/auth/2fa/verify", s.verify2FA)
			r.Post("/auth/2fa/enrol/begin", s.beginEnrol)
			r.Post("/auth/2fa/enrol/confirm", s.confirmEnrol)
			r.Post("/auth/oidc/start", s.oidcStart)
			r.Post("/auth/oidc/complete", s.oidcComplete)
		})

		// ── Fully authenticated ──
		r.Group(func(r chi.Router) {
			r.Use(s.requireStage(auth.StageFull))

			r.Get("/me", s.me)
			r.Post("/me/password", s.changePassword)
			r.Post("/me/recovery-codes", s.regenRecoveryCodes)

			r.Get("/nodes", s.listNodes)
			r.Get("/nodes/{id}", s.getNode)
			r.Post("/nodes/{id}/poll", s.pollNode)

			r.Group(func(r chi.Router) {
				r.Use(requireAdmin)
				r.Post("/nodes/probe", s.probeNode)
				r.Post("/nodes/{id}/connect", s.connectNode)
				// Control panel: allow-listed Webux calls and a terminal, as this operator.
				r.HandleFunc("/nodes/{id}/remote/*", s.remoteProxy)
				r.Get("/nodes/{id}/terminal", s.nodeTerminal)
				r.Post("/nodes/discover", s.discover)
				r.Post("/nodes/import/parse", s.parseImport)
				r.Post("/nodes/bulk", s.bulkCreateNodes)

				r.Get("/discovery/jobs", s.listJobs)
				r.Post("/discovery/jobs", s.createJob)
				r.Get("/discovery/jobs/{id}", s.getJob)
				r.Put("/discovery/jobs/{id}", s.updateJob)
				r.Delete("/discovery/jobs/{id}", s.deleteJob)
				r.Post("/discovery/jobs/{id}/run", s.runJob)

				r.Get("/settings", s.getSettings)
				r.Put("/settings", s.putSettings)

				r.Get("/credentials", s.listCredentials)
				r.Post("/credentials", s.createCredential)
				r.Put("/credentials/{id}", s.updateCredential)
				r.Delete("/credentials/{id}", s.deleteCredential)

				r.Post("/nodes", s.createNode)
				r.Put("/nodes/{id}", s.updateNode)
				r.Delete("/nodes/{id}", s.deleteNode)

				r.Get("/operators", s.listOperators)
				r.Post("/operators", s.createOperator)
				r.Put("/operators/{id}", s.updateOperator)
				r.Delete("/operators/{id}", s.deleteOperator)
				r.Post("/operators/{id}/reset-2fa", s.resetOperator2FA)
				r.Put("/operators/{id}/idp-email", s.setOperatorIdPEmail)

				r.Get("/audit", s.listAudit)
			})
		})

		r.NotFound(func(w http.ResponseWriter, _ *http.Request) { writeError(w, 404, "not found") })
	})

	r.Handle("/*", spaHandler(s.WebFS))
	return r
}

// spaHandler serves built assets and falls back to index.html for the hash router.
func spaHandler(webFS fs.FS) http.Handler {
	files := http.FileServer(http.FS(webFS))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := strings.TrimPrefix(r.URL.Path, "/")
		if p != "" {
			if f, err := webFS.Open(p); err == nil {
				f.Close()
				if strings.HasPrefix(p, "assets/") {
					w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
				}
				files.ServeHTTP(w, r)
				return
			}
		}
		idx, err := fs.ReadFile(webFS, "index.html")
		if err != nil {
			http.Error(w, "frontend not built: run `make web`", http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		w.Write(idx)
	})
}

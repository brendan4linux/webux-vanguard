// SPDX-License-Identifier: AGPL-3.0-or-later

package api

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/brendan4linux/webux-vanguard/internal/nodes"
	"github.com/brendan4linux/webux-vanguard/internal/settings"
)

// ── Settings ───────────────────────────────────────────────────────────────

func (s *Server) settingsView(r *http.Request) map[string]any {
	m := s.Settings.MFA()
	ops, _ := s.Auth.ListOperators()
	linked := 0
	for i := range ops {
		if method, _ := s.secondFactor(&ops[i]); method != "totp" {
			linked++
		}
	}
	return map[string]any{
		"discovery": map[string]any{
			"interval_minutes":         int(s.Settings.DiscoveryInterval() / time.Minute),
			"default_interval_minutes": int(settings.DefaultDiscoveryInterval / time.Minute),
		},
		"mfa": m,
		"mfa_info": map[string]any{
			"callback_url":     s.redirectURL(r, m),
			"operators":        len(ops),
			"operators_on_idp": linked,
		},
	}
}

// GET /api/settings
func (s *Server) getSettings(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.settingsView(r))
}

// PUT /api/settings {discovery:{interval_minutes}, mfa:{…}} — either part may be omitted.
func (s *Server) putSettings(w http.ResponseWriter, r *http.Request) {
	op := operatorFrom(r)
	var req struct {
		Discovery *struct {
			IntervalMinutes int `json:"interval_minutes"`
		} `json:"discovery"`
		MFA *settings.MFAInput `json:"mfa"`
	}
	if !decode(w, r, &req) {
		return
	}
	if req.Discovery != nil {
		before := s.Settings.DiscoveryInterval()
		d := time.Duration(req.Discovery.IntervalMinutes) * time.Minute
		if err := s.Settings.SetDiscoveryInterval(d); err != nil {
			writeError(w, 400, err.Error())
			return
		}
		if d != before {
			s.Audit.Record(op.Username, "settings.discovery", "", "interval "+fmtInterval(before)+" → "+fmtInterval(d), clientIP(r), true)
		}
	}
	if req.MFA != nil {
		before := s.Settings.MFA()
		in := *req.MFA
		if in.Provider == settings.ProviderOkta {
			iss, err := settings.NormaliseIssuer(in.Okta.Issuer)
			if err != nil {
				writeError(w, 400, err.Error())
				return
			}
			if iss != "" {
				if err := s.OIDC.Check(r.Context(), iss); err != nil {
					writeError(w, 400, err.Error())
					return
				}
			}
		}
		after, err := s.Settings.SetMFA(in)
		if err != nil {
			s.Audit.Record(op.Username, "settings.mfa", "", err.Error(), clientIP(r), false)
			writeError(w, 400, err.Error())
			return
		}
		detail := []string{"provider " + before.Provider + " → " + after.Provider}
		if in.Okta.ClientSecret != "" {
			detail = append(detail, "Okta client secret replaced")
		}
		if in.Google.ClientSecret != "" {
			detail = append(detail, "Google client secret replaced")
		}
		s.Audit.Record(op.Username, "settings.mfa", "", strings.Join(detail, "; "), clientIP(r), true)
	}
	writeJSON(w, 200, s.settingsView(r))
}

func fmtInterval(d time.Duration) string {
	if d == 0 {
		return "off"
	}
	if d%time.Hour == 0 {
		return fmt.Sprintf("%dh", int(d/time.Hour))
	}
	return fmt.Sprintf("%dm", int(d/time.Minute))
}

// PUT /api/operators/{id}/idp-email {email}
func (s *Server) setOperatorIdPEmail(w http.ResponseWriter, r *http.Request) {
	admin := operatorFrom(r)
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	var req struct {
		Email string `json:"email"`
	}
	if !decode(w, r, &req) {
		return
	}
	target, err := s.Auth.GetOperator(id)
	if err != nil {
		writeError(w, 404, "operator not found")
		return
	}
	if err := s.Auth.SetIdPEmail(id, req.Email); err != nil {
		writeError(w, 400, err.Error())
		return
	}
	op, _ := s.Auth.GetOperator(id)
	detail := "cleared"
	if op.IdPEmail != "" {
		detail = op.IdPEmail
	}
	s.Audit.Record(admin.Username, "operator.idp_email", target.Username, detail, clientIP(r), true)
	writeJSON(w, 200, op)
}

// ── Saved discovery jobs ───────────────────────────────────────────────────

func (s *Server) listJobs(w http.ResponseWriter, r *http.Request) {
	list, err := s.Nodes.ListJobs()
	if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	s.Jobs.Decorate(list)
	writeJSON(w, 200, map[string]any{
		"jobs":             list,
		"interval_minutes": int(s.Settings.DiscoveryInterval() / time.Minute),
	})
}

func (s *Server) getJob(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	j, err := s.Nodes.GetJob(id)
	if errors.Is(err, nodes.ErrNotFound) {
		writeError(w, 404, "discovery job not found")
		return
	} else if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	one := []nodes.DiscoveryJob{*j}
	s.Jobs.Decorate(one)
	writeJSON(w, 200, one[0])
}

func (s *Server) createJob(w http.ResponseWriter, r *http.Request) {
	op := operatorFrom(r)
	var in nodes.JobInput
	if !decode(w, r, &in) {
		return
	}
	j, err := s.Nodes.CreateJob(in, op.Username)
	if err != nil {
		writeError(w, 400, err.Error())
		return
	}
	s.Audit.Record(op.Username, "discovery.job.create", j.Name, j.Targets, clientIP(r), true)
	s.Jobs.Start(j.ID, op.Username) // first results right away
	one := []nodes.DiscoveryJob{*j}
	s.Jobs.Decorate(one)
	one[0].Running = true
	writeJSON(w, 201, one[0])
}

func (s *Server) updateJob(w http.ResponseWriter, r *http.Request) {
	op := operatorFrom(r)
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	var in nodes.JobInput
	if !decode(w, r, &in) {
		return
	}
	j, err := s.Nodes.UpdateJob(id, in)
	if errors.Is(err, nodes.ErrNotFound) {
		writeError(w, 404, "discovery job not found")
		return
	} else if err != nil {
		writeError(w, 400, err.Error())
		return
	}
	state := "active"
	if !j.Enabled {
		state = "paused"
	}
	s.Audit.Record(op.Username, "discovery.job.update", j.Name, j.Targets+" ("+state+")", clientIP(r), true)
	one := []nodes.DiscoveryJob{*j}
	s.Jobs.Decorate(one)
	writeJSON(w, 200, one[0])
}

func (s *Server) deleteJob(w http.ResponseWriter, r *http.Request) {
	op := operatorFrom(r)
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	j, err := s.Nodes.GetJob(id)
	if err != nil {
		writeError(w, 404, "discovery job not found")
		return
	}
	if err := s.Nodes.DeleteJob(id); err != nil {
		writeError(w, 500, err.Error())
		return
	}
	s.Audit.Record(op.Username, "discovery.job.delete", j.Name, "", clientIP(r), true)
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// POST /api/discovery/jobs/{id}/run — start a run now (in the background).
func (s *Server) runJob(w http.ResponseWriter, r *http.Request) {
	op := operatorFrom(r)
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	if _, err := s.Nodes.GetJob(id); err != nil {
		writeError(w, 404, "discovery job not found")
		return
	}
	if !s.Jobs.Start(id, op.Username) {
		writeError(w, http.StatusConflict, "this job is already running")
		return
	}
	writeJSON(w, 202, map[string]bool{"started": true})
}

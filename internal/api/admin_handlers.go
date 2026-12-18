// SPDX-License-Identifier: AGPL-3.0-or-later

package api

import (
	"context"
	"errors"
	"net/http"
	"strconv"

	"github.com/go-chi/chi/v5"

	"github.com/brendan4linux/webux-vanguard/internal/nodes"
)

func idParam(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(chi.URLParam(r, "id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, 400, "invalid id")
		return 0, false
	}
	return id, true
}

// ── Nodes ──────────────────────────────────────────────────────────────────

func (s *Server) listNodes(w http.ResponseWriter, r *http.Request) {
	list, err := s.Nodes.List()
	if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, list)
}

func (s *Server) getNode(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	n, err := s.Nodes.Get(id)
	if errors.Is(err, nodes.ErrNotFound) {
		writeError(w, 404, err.Error())
		return
	} else if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, n)
}

func (s *Server) pollNode(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	if _, err := s.Nodes.Get(id); err != nil {
		writeError(w, 404, "node not found")
		return
	}
	s.Poller.PollOne(r.Context(), id, true)
	n, _ := s.Nodes.Get(id)
	writeJSON(w, 200, n)
}

// POST /api/nodes/{id}/connect — get a one-time link that signs the operator
// into the node's own Webux, as their Vanguard username. Admin only: a Webux
// session has full control of that server.
func (s *Server) connectNode(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	n, err := s.Nodes.Get(id)
	if err != nil {
		writeError(w, 404, "node not found")
		return
	}
	var req connectRequest
	if err := decodeOptional(r, &req); err != nil {
		writeError(w, 400, "invalid JSON body")
		return
	}
	if !validNext(req.Next) {
		writeError(w, 400, "invalid Webux page")
		return
	}
	op := operatorFrom(r)
	link, err := s.Poller.Handoff(r.Context(), id, op.Username, req.Next)
	if err != nil {
		s.Audit.Record(op.Username, "node.connect", n.Name, err.Error(), clientIP(r), false)
		writeError(w, http.StatusBadGateway, err.Error())
		return
	}
	detail := "signed in to Webux as " + op.Username
	if req.Next != "" {
		detail += " → " + req.Next
	}
	s.Audit.Record(op.Username, "node.connect", n.Name, detail, clientIP(r), true)
	writeJSON(w, 200, map[string]string{"url": link, "username": op.Username})
}

// POST /api/nodes/probe — show the node's cert so the admin can verify it
// out of band (e.g. against `openssl x509 -fingerprint -sha256` on the node).
func (s *Server) probeNode(w http.ResponseWriter, r *http.Request) {
	var req struct {
		URL string `json:"url"`
	}
	if !decode(w, r, &req) {
		return
	}
	u, err := nodes.NormaliseURL(req.URL)
	if err != nil {
		writeError(w, 400, err.Error())
		return
	}
	info, err := nodes.ProbeCertificate(r.Context(), u)
	if err != nil {
		writeError(w, 502, "could not reach node: "+err.Error())
		return
	}
	s.Audit.Record(operatorFrom(r).Username, "node.probe", u, info.Fingerprint, clientIP(r), true)
	writeJSON(w, 200, map[string]any{"url": u, "cert": info})
}

func (s *Server) createNode(w http.ResponseWriter, r *http.Request) {
	op := operatorFrom(r)
	var in nodes.Input
	if !decode(w, r, &in) {
		return
	}
	n, err := s.Nodes.Create(in, op.Username)
	if err != nil {
		s.Audit.Record(op.Username, "node.create", in.Name, err.Error(), clientIP(r), false)
		writeError(w, 400, err.Error())
		return
	}
	s.Audit.Record(op.Username, "node.create", n.Name, n.URL+" fp="+n.Fingerprint, clientIP(r), true)
	go s.Poller.PollOne(context.Background(), n.ID, true)
	writeJSON(w, 201, n)
}

func (s *Server) updateNode(w http.ResponseWriter, r *http.Request) {
	op := operatorFrom(r)
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	var in nodes.Input
	if !decode(w, r, &in) {
		return
	}
	n, err := s.Nodes.Update(id, in)
	if errors.Is(err, nodes.ErrNotFound) {
		writeError(w, 404, err.Error())
		return
	}
	if err != nil {
		s.Audit.Record(op.Username, "node.update", strconv.FormatInt(id, 10), err.Error(), clientIP(r), false)
		writeError(w, 400, err.Error())
		return
	}
	detail := n.URL + " fp=" + n.Fingerprint
	if in.Token != "" {
		detail += " (token replaced)"
	}
	s.Audit.Record(op.Username, "node.update", n.Name, detail, clientIP(r), true)
	go s.Poller.PollOne(context.Background(), n.ID, true)
	writeJSON(w, 200, n)
}

func (s *Server) deleteNode(w http.ResponseWriter, r *http.Request) {
	op := operatorFrom(r)
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	n, err := s.Nodes.Get(id)
	if err != nil {
		writeError(w, 404, "node not found")
		return
	}
	if err := s.Nodes.Delete(id); err != nil {
		writeError(w, 500, err.Error())
		return
	}
	s.Remote.Forget(id)
	s.Audit.Record(op.Username, "node.delete", n.Name, n.URL, clientIP(r), true)
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// ── Operators ──────────────────────────────────────────────────────────────

func (s *Server) listOperators(w http.ResponseWriter, r *http.Request) {
	list, err := s.Auth.ListOperators()
	if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, list)
}

func (s *Server) createOperator(w http.ResponseWriter, r *http.Request) {
	admin := operatorFrom(r)
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
		Role     string `json:"role"`
	}
	if !decode(w, r, &req) {
		return
	}
	op, err := s.Auth.CreateOperator(req.Username, req.Password, req.Role)
	if err != nil {
		s.Audit.Record(admin.Username, "operator.create", req.Username, err.Error(), clientIP(r), false)
		writeError(w, 400, err.Error())
		return
	}
	s.Audit.Record(admin.Username, "operator.create", op.Username, "role="+op.Role, clientIP(r), true)
	writeJSON(w, 201, op)
}

func (s *Server) updateOperator(w http.ResponseWriter, r *http.Request) {
	admin := operatorFrom(r)
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	var req struct {
		Role     string `json:"role"`
		Disabled bool   `json:"disabled"`
	}
	if !decode(w, r, &req) {
		return
	}
	target, err := s.Auth.GetOperator(id)
	if err != nil {
		writeError(w, 404, "operator not found")
		return
	}
	if err := s.Auth.UpdateOperator(id, req.Role, req.Disabled); err != nil {
		s.Audit.Record(admin.Username, "operator.update", target.Username, err.Error(), clientIP(r), false)
		writeError(w, 400, err.Error())
		return
	}
	s.Audit.Record(admin.Username, "operator.update", target.Username,
		"role="+req.Role+" disabled="+strconv.FormatBool(req.Disabled), clientIP(r), true)
	op, _ := s.Auth.GetOperator(id)
	writeJSON(w, 200, op)
}

func (s *Server) deleteOperator(w http.ResponseWriter, r *http.Request) {
	admin := operatorFrom(r)
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	if id == admin.ID {
		writeError(w, 400, "you cannot delete your own account")
		return
	}
	target, err := s.Auth.GetOperator(id)
	if err != nil {
		writeError(w, 404, "operator not found")
		return
	}
	if err := s.Auth.DeleteOperator(id); err != nil {
		writeError(w, 400, err.Error())
		return
	}
	s.Audit.Record(admin.Username, "operator.delete", target.Username, "", clientIP(r), true)
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) resetOperator2FA(w http.ResponseWriter, r *http.Request) {
	admin := operatorFrom(r)
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	if id == admin.ID {
		writeError(w, 400, "use another admin account (or the CLI) to reset your own 2FA")
		return
	}
	target, err := s.Auth.GetOperator(id)
	if err != nil {
		writeError(w, 404, "operator not found")
		return
	}
	if err := s.Auth.ResetTOTP(id); err != nil {
		writeError(w, 500, err.Error())
		return
	}
	s.Audit.Record(admin.Username, "operator.reset_2fa", target.Username, "must re-enrol at next login", clientIP(r), true)
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// ── Audit ──────────────────────────────────────────────────────────────────

func (s *Server) listAudit(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	before, _ := strconv.ParseInt(q.Get("before"), 10, 64)
	list, err := s.Audit.List(limit, before, q.Get("operator"))
	if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, list)
}

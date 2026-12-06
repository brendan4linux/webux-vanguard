// SPDX-License-Identifier: AGPL-3.0-or-later

package api

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/brendan4linux/webux-vanguard/internal/nodes"
)

// ── Shared credentials ─────────────────────────────────────────────────────

func (s *Server) listCredentials(w http.ResponseWriter, r *http.Request) {
	list, err := s.Nodes.ListCredentials()
	if err != nil {
		writeError(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, list)
}

func (s *Server) createCredential(w http.ResponseWriter, r *http.Request) {
	op := operatorFrom(r)
	var in nodes.CredentialInput
	if !decode(w, r, &in) {
		return
	}
	c, err := s.Nodes.CreateCredential(in, op.Username)
	if err != nil {
		s.Audit.Record(op.Username, "credential.create", in.Name, err.Error(), clientIP(r), false)
		writeError(w, 400, err.Error())
		return
	}
	s.Audit.Record(op.Username, "credential.create", c.Name, "", clientIP(r), true)
	writeJSON(w, 201, c)
}

func (s *Server) updateCredential(w http.ResponseWriter, r *http.Request) {
	op := operatorFrom(r)
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	var in nodes.CredentialInput
	if !decode(w, r, &in) {
		return
	}
	c, rotated, err := s.Nodes.UpdateCredential(id, in)
	if errors.Is(err, nodes.ErrNotFound) {
		writeError(w, 404, "credential not found")
		return
	}
	if err != nil {
		writeError(w, 400, err.Error())
		return
	}
	detail := "renamed/edited"
	if rotated {
		detail = fmt.Sprintf("token rotated; used by %d server(s)", c.NodeCount)
		go s.Poller.PollAll(context.Background())
	}
	s.Audit.Record(op.Username, "credential.update", c.Name, detail, clientIP(r), true)
	writeJSON(w, 200, c)
}

func (s *Server) deleteCredential(w http.ResponseWriter, r *http.Request) {
	op := operatorFrom(r)
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	c, err := s.Nodes.GetCredential(id)
	if err != nil {
		writeError(w, 404, "credential not found")
		return
	}
	if err := s.Nodes.DeleteCredential(id); err != nil {
		writeError(w, 400, err.Error())
		return
	}
	s.Audit.Record(op.Username, "credential.delete", c.Name, "", clientIP(r), true)
	writeJSON(w, 200, map[string]bool{"ok": true})
}

// ── Bulk enrolment ─────────────────────────────────────────────────────────

const maxImportBytes = 4 << 20

// POST /api/nodes/import/parse (multipart "file") — parse a CSV/XLSX and
// probe each server's certificate anonymously. Nothing is saved.
func (s *Server) parseImport(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxImportBytes+64<<10)
	f, hdr, err := r.FormFile("file")
	if err != nil {
		writeError(w, 400, "upload a .csv or .xlsx file (max 4 MB)")
		return
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxImportBytes))
	if err != nil {
		writeError(w, 400, "could not read upload")
		return
	}
	rows, err := nodes.ParseImportFile(hdr.Filename, data)
	if err != nil {
		writeError(w, 400, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	cands := nodes.ProbeRows(ctx, rows)
	s.Nodes.MarkExisting(cands)
	s.Audit.Record(operatorFrom(r).Username, "node.import.parse", hdr.Filename, fmt.Sprintf("%d row(s)", len(rows)), clientIP(r), true)
	writeJSON(w, 200, map[string]any{"candidates": cands})
}

// POST /api/nodes/discover {targets, ports} — anonymous scan for Webux.
func (s *Server) discover(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Targets string `json:"targets"`
		Ports   []int  `json:"ports"`
	}
	if !decode(w, r, &req) {
		return
	}
	addrs, err := nodes.ExpandTargets(req.Targets)
	if err != nil {
		writeError(w, 400, err.Error())
		return
	}
	if len(req.Ports) == 0 {
		req.Ports = []int{8989}
	}
	if len(req.Ports) > 4 {
		writeError(w, 400, "scan at most 4 ports at a time")
		return
	}
	for _, p := range req.Ports {
		if p < 1 || p > 65535 {
			writeError(w, 400, "invalid port")
			return
		}
	}
	if len(addrs)*len(req.Ports) > 2*nodes.MaxDiscoveryHosts {
		writeError(w, 400, "too many address/port combinations; narrow the range")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 50*time.Second)
	defer cancel()
	start := time.Now()
	cands := nodes.Discover(ctx, addrs, req.Ports)
	s.Nodes.MarkExisting(cands)
	webux := 0
	for _, c := range cands {
		if c.IsWebux {
			webux++
		}
	}
	s.Audit.Record(operatorFrom(r).Username, "node.discover", req.Targets,
		fmt.Sprintf("%d address(es), %d responding, %d Webux", len(addrs), len(cands), webux), clientIP(r), true)
	writeJSON(w, 200, map[string]any{
		"candidates": cands, "scanned": len(addrs) * len(req.Ports),
		"seconds": time.Since(start).Seconds(), "partial": ctx.Err() != nil,
	})
}

// POST /api/nodes/bulk — enrol many servers at once, pinning the
// fingerprints the admin reviewed. All use one shared credential.
func (s *Server) bulkCreateNodes(w http.ResponseWriter, r *http.Request) {
	op := operatorFrom(r)
	var req struct {
		CredentialID int64 `json:"credential_id"`
		Nodes        []struct {
			Name        string   `json:"name"`
			URL         string   `json:"url"`
			Fingerprint string   `json:"fingerprint"`
			Tags        []string `json:"tags"`
			Notes       string   `json:"notes"`
		} `json:"nodes"`
	}
	if !decode(w, r, &req) {
		return
	}
	if len(req.Nodes) == 0 || len(req.Nodes) > nodes.MaxImportRows {
		writeError(w, 400, fmt.Sprintf("send between 1 and %d servers", nodes.MaxImportRows))
		return
	}
	cred, err := s.Nodes.GetCredential(req.CredentialID)
	if err != nil {
		writeError(w, 400, "choose a shared credential for these servers")
		return
	}
	type result struct {
		Name  string      `json:"name"`
		URL   string      `json:"url"`
		Node  *nodes.Node `json:"node,omitempty"`
		Error string      `json:"error,omitempty"`
	}
	results := make([]result, 0, len(req.Nodes))
	created := 0
	for _, n := range req.Nodes {
		id := cred.ID
		node, err := s.Nodes.Create(nodes.Input{
			Name: n.Name, URL: n.URL, Fingerprint: n.Fingerprint,
			Tags: n.Tags, Notes: n.Notes, CredentialID: &id,
		}, op.Username)
		res := result{Name: n.Name, URL: n.URL}
		if err != nil {
			res.Error = err.Error()
			s.Audit.Record(op.Username, "node.create", n.Name, "bulk: "+err.Error(), clientIP(r), false)
		} else {
			res.Node = node
			created++
			s.Audit.Record(op.Username, "node.create", node.Name,
				"bulk via credential "+cred.Name+" "+node.URL+" fp="+node.Fingerprint, clientIP(r), true)
		}
		results = append(results, res)
	}
	if created > 0 {
		go s.Poller.PollAll(context.Background())
	}
	writeJSON(w, 200, map[string]any{"created": created, "results": results})
}

// SPDX-License-Identifier: AGPL-3.0-or-later

package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/gorilla/websocket"

	"github.com/brendan4linux/webux-vanguard/internal/nodes"
)

// ── Control panel: remote Webux calls ──────────────────────────────────────

// remoteProxy handles /api/nodes/{id}/remote/* — runs one allow-listed Webux
// API call on the node as the signed-in operator and streams the answer
// back (plain JSON, text, or a server-sent event stream).
func (s *Server) remoteProxy(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	esc := r.URL.EscapedPath()
	marker := fmt.Sprintf("/api/nodes/%d/remote/", id)
	if !strings.HasPrefix(esc, marker) {
		writeError(w, 404, "not found")
		return
	}
	pathEsc := "/api/" + strings.TrimPrefix(esc, marker)
	lower := strings.ToLower(pathEsc)
	if strings.Contains(lower, "%2f") || strings.Contains(lower, "%5c") {
		writeError(w, 400, "invalid path")
		return
	}
	path, err := url.PathUnescape(pathEsc)
	if err != nil || !nodes.RemoteAllowed(r.Method, path) {
		writeError(w, 403, nodes.ErrNotAllowed.Error())
		return
	}
	n, err := s.Nodes.Get(id)
	if err != nil {
		writeError(w, 404, "node not found")
		return
	}
	op := operatorFrom(r)

	var body []byte
	if r.Body != nil && r.Method != http.MethodGet {
		if body, err = io.ReadAll(r.Body); err != nil {
			writeError(w, 413, "request too large")
			return
		}
	}
	pq := pathEsc
	if r.URL.RawQuery != "" {
		pq += "?" + r.URL.RawQuery
	}
	write := nodes.RemoteIsWrite(r.Method)
	resp, err := s.Remote.Do(r.Context(), id, op.Username, r.Method, pq, r.Header.Get("Content-Type"), body)
	if err != nil {
		if write {
			s.Audit.Record(op.Username, "node.remote", n.Name, r.Method+" "+path+": "+err.Error(), clientIP(r), false)
		}
		writeError(w, http.StatusBadGateway, "could not reach "+n.Name+": "+err.Error())
		return
	}
	defer resp.Body.Close()
	if write {
		s.Audit.Record(op.Username, "node.remote", n.Name,
			fmt.Sprintf("%s %s → HTTP %d", r.Method, path, resp.StatusCode), clientIP(r), resp.StatusCode < 400)
	}

	status := resp.StatusCode
	if status == http.StatusUnauthorized {
		// Never pass a node's 401 through: the browser would read it as its
		// own Vanguard session ending.
		writeError(w, http.StatusBadGateway, n.Name+" rejected Vanguard's API token")
		return
	}
	for _, h := range []string{"Content-Type", "Content-Disposition"} {
		if v := resp.Header.Get(h); v != "" {
			w.Header().Set(h, v)
		}
	}
	if strings.HasPrefix(resp.Header.Get("Content-Type"), "text/html") {
		// An older Webux answers unknown /api paths with its SPA page.
		writeError(w, http.StatusNotImplemented, "this server's Webux does not support that feature")
		return
	}
	w.Header().Set("X-Accel-Buffering", "no")
	// Log follows and package output stream for longer than the server's
	// default write timeout.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
	w.WriteHeader(status)
	flusher, _ := w.(http.Flusher)
	buf := make([]byte, 16<<10)
	for {
		k, rerr := resp.Body.Read(buf)
		if k > 0 {
			if _, werr := w.Write(buf[:k]); werr != nil {
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
		if rerr != nil {
			return
		}
	}
}

// connectRequest is Connect's optional body: {"next":"#/files?path=/etc"}
// signs the operator in to the node's Webux and opens that page.
type connectRequest struct {
	Next string `json:"next"`
}

// nextRe matches Webux's own rule for handoff landing pages.
var nextRe = regexp.MustCompile(`^#/[a-z][a-z0-9-]{0,31}(\?[A-Za-z0-9._~%/=&+:@,-]{0,1000})?$`)

func validNext(next string) bool { return next == "" || nextRe.MatchString(next) }

// ── Control panel: terminal ────────────────────────────────────────────────

var termUpgrader = websocket.Upgrader{
	ReadBufferSize:  4096,
	WriteBufferSize: 4096,
	// Same-origin only: a WebSocket isn't covered by the CSRF header check,
	// and the session cookie alone must never open a shell for another site.
	CheckOrigin: func(r *http.Request) bool {
		return r.Header.Get("Origin") == "https://"+r.Host
	},
}

// nodeTerminal handles GET /api/nodes/{id}/terminal (WebSocket): bridges the
// browser to the node's /ws/terminal, started as the operator's Linux user.
func (s *Server) nodeTerminal(w http.ResponseWriter, r *http.Request) {
	id, ok := idParam(w, r)
	if !ok {
		return
	}
	n, err := s.Nodes.Get(id)
	if err != nil {
		writeError(w, 404, "node not found")
		return
	}
	op := operatorFrom(r)
	tok := tokenFrom(r)
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Time{})
	_ = rc.SetWriteDeadline(time.Time{})
	client, err := termUpgrader.Upgrade(w, r, nil)
	if err != nil {
		return // Upgrade already answered
	}
	defer client.Close()

	upstream, err := s.Remote.DialTerminal(r.Context(), id, op.Username)
	if err != nil {
		s.Audit.Record(op.Username, "node.terminal", n.Name, err.Error(), clientIP(r), false)
		client.WriteMessage(websocket.TextMessage, []byte("\r\n\x1b[31m"+err.Error()+"\x1b[0m\r\n"))
		client.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, "unavailable"))
		return
	}
	defer upstream.Close()
	s.Audit.Record(op.Username, "node.terminal", n.Name, "opened a terminal as "+op.Username, clientIP(r), true)

	done := make(chan struct{}, 2)
	pump := func(dst, src *websocket.Conn) {
		defer func() { done <- struct{}{} }()
		for {
			mt, data, err := src.ReadMessage()
			if err != nil {
				return
			}
			if err := dst.WriteMessage(mt, data); err != nil {
				return
			}
		}
	}
	go pump(upstream, client)
	go pump(client, upstream)

	// Close the shell when the operator's Vanguard session ends (sign-out,
	// expiry, account disabled), not only when the tab closes.
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-done:
			return
		case <-t.C:
			if _, _, err := s.Auth.Lookup(tok); err != nil {
				client.WriteMessage(websocket.TextMessage, []byte("\r\n\x1b[33m[Vanguard session ended]\x1b[0m\r\n"))
				return
			}
		}
	}
}

func decodeOptional(r *http.Request, v any) error {
	if r.ContentLength == 0 {
		return nil
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil && !errors.Is(err, io.EOF) {
		return err
	}
	return nil
}

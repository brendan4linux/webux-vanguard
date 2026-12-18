// SPDX-License-Identifier: AGPL-3.0-or-later

package api

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/brendan4linux/webux-vanguard/internal/auth"
	"github.com/brendan4linux/webux-vanguard/internal/nodes"
)

func TestRemoteControlProxy(t *testing.T) {
	h := newHarness(t)
	h.auth.CreateOperator("admin", "correct-horse-battery", auth.RoleAdmin)
	h.enrol(h.cli, "admin", "correct-horse-battery")

	var mu sync.Mutex
	var hits []string
	node := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/system/") || r.URL.Path == "/api/health" ||
			r.URL.Path == "/api/hardening" || r.URL.Path == "/api/performance" {
			// The poller, polling the new node in the background.
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{}`)
			return
		}
		mu.Lock()
		hits = append(hits, fmt.Sprintf("%s %s?%s as=%s token=%v", r.Method, r.URL.EscapedPath(), r.URL.RawQuery,
			r.Header.Get("X-Webux-Act-As"), r.Header.Get("X-Webux-Token") != ""))
		mu.Unlock()
		if r.Header.Get("X-Webux-Token") != "tok" {
			if c, err := r.Cookie("webux_session"); err != nil || c.Value != "admin-jwt" {
				http.Error(w, `{"error":"unauthorized"}`, 401)
				return
			}
		} else {
			http.SetCookie(w, &http.Cookie{Name: "webux_session", Value: "admin-jwt", Path: "/", Secure: true})
		}
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"ok":true,"body":%q}`, body)
	}))
	t.Cleanup(node.Close)

	code, b := h.call("POST", "/api/nodes", map[string]any{
		"name": "web-01", "url": node.URL, "fingerprint": nodes.Fingerprint(node.Certificate()), "token": "tok",
	})
	if code != 201 {
		t.Fatalf("create node: %d %v", code, b)
	}
	id := int(b["id"].(float64))
	base := fmt.Sprintf("/api/nodes/%d/remote", id)

	// An allowed action reaches the node as the operator, body intact.
	code, b = h.call("POST", base+"/services/nginx.service/action", map[string]string{"action": "restart"})
	if code != 200 || b["ok"] != true || !strings.Contains(b["body"].(string), "restart") {
		t.Fatalf("service action: %d %v", code, b)
	}
	// A read reuses the Webux session the node handed back.
	if code, b = h.call("GET", base+"/services?x=1", nil); code != 200 {
		t.Fatalf("list services: %d %v", code, b)
	}
	mu.Lock()
	if len(hits) != 2 || hits[0] != "POST /api/services/nginx.service/action? as=admin token=true" ||
		hits[1] != "GET /api/services?x=1 as= token=false" {
		t.Fatalf("node saw %q", hits)
	}
	mu.Unlock()

	// Anything off the allow-list never leaves Vanguard.
	for _, c := range []struct{ m, p string }{
		{"GET", "/settings/auth"}, {"PUT", "/settings/auth"}, {"POST", "/files/write"},
		{"POST", "/ansible/run"}, {"POST", "/processes/1/kill"}, {"POST", "/auth/handoff"},
		{"POST", "/users/a%2Flock"}, {"GET", "/services/../settings/auth"},
	} {
		if code, _ := h.call(c.m, base+c.p, map[string]string{}); code != 403 && code != 400 && code != 404 {
			t.Errorf("%s %s should be refused, got %d", c.m, c.p, code)
		}
	}
	mu.Lock()
	if len(hits) != 2 {
		t.Fatalf("refused calls reached the node: %q", hits[2:])
	}
	mu.Unlock()

	// Writes are audited; operators (non-admin) can't use the panel.
	resp, _ := h.cli.Get(h.srv.URL + "/api/audit")
	raw, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if !strings.Contains(string(raw), `"node.remote"`) || !strings.Contains(string(raw), "POST /api/services/nginx.service/action") {
		t.Fatalf("remote action not audited: %s", raw)
	}
	h.auth.CreateOperator("viewer", "another-long-password", auth.RoleOperator)
	vc := h.newClient()
	h.clock = h.clock.Add(time.Minute)
	h.enrol(vc, "viewer", "another-long-password")
	if code, _ := h.do(vc, "GET", base+"/services", nil, true); code != 403 {
		t.Fatalf("operator remote should be 403, got %d", code)
	}
	// Writes still need the CSRF header.
	if code, _ := h.do(h.cli, "POST", base+"/services/nginx.service/action", map[string]string{}, false); code != 403 {
		t.Fatalf("missing CSRF header should be 403, got %d", code)
	}
}

func TestRemoteAllowList(t *testing.T) {
	ok := []string{"GET /api/services", "POST /api/users/bob/lock", "DELETE /api/users/bob",
		"POST /api/firewall/rules", "GET /api/network/routes", "PUT /api/webservers/nginx/config",
		"POST /api/packages/install", "DELETE /api/cron", "GET /api/containers/images", "GET /api/files"}
	bad := []string{"GET /api/settings/auth", "PUT /api/files/write", "GET /api/files/read", "POST /api/databases/connect",
		"POST /api/network/interfaces/eth0/mtu", "POST /api/puppet/run", "GET /api/ai/status", "POST /api/disks/extend",
		"GET /api/services/../settings", "POST /api/auth/handoff", "PUT /api/terminal/settings"}
	for _, l := range ok {
		m, p, _ := strings.Cut(l, " ")
		if !nodes.RemoteAllowed(m, p) {
			t.Errorf("%s should be allowed", l)
		}
	}
	for _, l := range bad {
		m, p, _ := strings.Cut(l, " ")
		if nodes.RemoteAllowed(m, p) {
			t.Errorf("%s should be refused", l)
		}
	}
	if !validNext("#/files?path=%2Fetc") || validNext("https://x") || validNext("#//x") {
		t.Error("validNext")
	}
}

// SPDX-License-Identifier: AGPL-3.0-or-later

package nodes

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/gorilla/websocket"
)

// Remote runs Webux API calls on a node for one Vanguard operator: the
// Control panel. Calls authenticate with the node's shared token plus
// X-Webux-Act-As, so the node records (and runs the terminal as) the
// operator, not "sso". Each operator gets their own cookie jar per node, so
// the Webux session a node hands back is reused for that operator only.
type Remote struct {
	Store *Store

	mu      sync.Mutex
	clients map[string]*remoteClient // node id|operator → client
}

type remoteClient struct {
	key  string // url|fingerprint|token: rebuild if any change
	base string
	tok  string
	fp   string
	http *http.Client
}

// ErrNotAllowed means the call is outside what the Control panel may do.
var ErrNotAllowed = errors.New("this Webux call is not available from Vanguard")

// ErrActAsUnsupported means the node's Webux ignores X-Webux-Act-As.
var ErrActAsUnsupported = errors.New("this server's Webux is too old for a remote terminal: update Webux on it")

// Allowed Webux API calls, as "METHOD /api/path" (no query). Anything else is
// refused before it reaches the node: no settings, auth, AI, file writes,
// database queries, Ansible/Puppet runs or process kills.
var remoteAllow = func() []*regexp.Regexp {
	seg := `[^/]+`
	rules := []string{
		// overview
		`GET /api/system/(info|stats)`,
		// services
		`GET /api/services`, `GET /api/services/` + seg, `GET /api/services/` + seg + `/logs`,
		`POST /api/services/` + seg + `/action`,
		// disks (read-only; browsing and extending happen on the node's Webux)
		`GET /api/disks`,
		// users & groups
		`GET /api/(users|groups|users/shells)`, `GET /api/users/` + seg,
		`POST /api/users`, `POST /api/groups`,
		`DELETE /api/users/` + seg,
		`POST /api/users/` + seg + `/(lock|unlock|groups)`,
		// ports & sockets
		`GET /api/ports`, `GET /api/ports/sockets`,
		// interfaces & routes (bring up/down only)
		`GET /api/network/(interfaces|routes)`,
		`GET /api/network/interfaces/` + seg + `/stats/stream`,
		`POST /api/network/interfaces/` + seg + `/state`,
		// firewall
		`GET /api/firewall`, `POST /api/firewall/(rules|enable|disable)`, `DELETE /api/firewall/rules/` + seg,
		// service map
		`GET /api/servicemap/(snapshot|connections|topology)`,
		// containers & images
		`GET /api/containers(/status|/images)?`,
		`GET /api/containers/` + seg + `/(logs|stats)`,
		`POST /api/containers/` + seg + `/action`, `POST /api/containers/run`,
		// databases (detect + security only; connecting happens on the node)
		`GET /api/databases`, `GET /api/databases/security`,
		// webservers
		`GET /api/webservers(/security)?`,
		`(GET|PUT) /api/webservers/` + seg + `/config`,
		`POST /api/webservers/` + seg + `/(test|reload)`,
		`GET /api/webservers/` + seg + `/sites`,
		`POST /api/webservers/` + seg + `/sites/` + seg + `/(enable|disable)`,
		// packages
		`GET /api/packages(/info|/upgradable|/search|/repos|/repos/flatpak|/flatpak)?`,
		`POST /api/packages/(install|remove|upgrade|update-cache|repos|repos/enable|repos/disable|repos/flatpak|flatpak/remove|flatpak/update)`,
		`DELETE /api/packages/(repos|repos/flatpak)`,
		// files (listing only; opening a folder goes to the node's Webux)
		`GET /api/files`,
		// cron
		`GET /api/cron(/schedules)?`, `(POST|PUT|DELETE) /api/cron`, `POST /api/cron/validate`,
		// terminal
		`GET /api/terminal/settings`,
	}
	out := make([]*regexp.Regexp, len(rules))
	for i, r := range rules {
		out[i] = regexp.MustCompile(`^` + r + `$`)
	}
	return out
}()

// RemoteAllowed reports whether method+path (unescaped, no query) may be
// proxied to a node.
func RemoteAllowed(method, path string) bool {
	if strings.Contains(path, "..") || strings.Contains(path, "//") {
		return false
	}
	line := method + " " + path
	for _, re := range remoteAllow {
		if re.MatchString(line) {
			return true
		}
	}
	return false
}

// RemoteIsWrite reports whether a call changes something (and so is audited).
func RemoteIsWrite(method string) bool {
	return method != http.MethodGet && method != http.MethodHead
}

func (r *Remote) client(id int64, operator string) (*remoteClient, error) {
	base, fp, tok, err := r.Store.credentials(id)
	if err != nil {
		return nil, err
	}
	key := base + "|" + fp + "|" + tok
	ck := fmt.Sprintf("%d|%s", id, operator)
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.clients == nil {
		r.clients = map[string]*remoteClient{}
	}
	if c, ok := r.clients[ck]; ok && c.key == key {
		return c, nil
	}
	tr := &http.Transport{
		Proxy:                 nil,
		TLSClientConfig:       pinnedTLS(fp),
		DialContext:           (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 2 * time.Minute, // package installs can be slow to start
		MaxIdleConnsPerHost:   4,
		IdleConnTimeout:       90 * time.Second,
	}
	jar, _ := cookiejar.New(nil)
	c := &remoteClient{
		key: key, base: base, tok: tok, fp: fp,
		// No overall timeout: logs, stats and package output stream until the
		// browser goes away, which cancels the request context.
		http: &http.Client{
			Transport: tr, Jar: jar,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
	r.clients[ck] = c
	return c, nil
}

// Forget drops cached clients for a node (deleted or re-keyed).
func (r *Remote) Forget(id int64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	prefix := fmt.Sprintf("%d|", id)
	for k := range r.clients {
		if strings.HasPrefix(k, prefix) {
			delete(r.clients, k)
		}
	}
}

func (c *remoteClient) hasSession() bool {
	u, _ := url.Parse(c.base)
	for _, ck := range c.http.Jar.Cookies(u) {
		if ck.Name == "webux_session" {
			return true
		}
	}
	return false
}

func (c *remoteClient) send(ctx context.Context, method, pathQuery, operator, ctype string, body []byte, withToken bool) (*http.Response, error) {
	var rd *bytes.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	var req *http.Request
	var err error
	if rd != nil {
		req, err = http.NewRequestWithContext(ctx, method, c.base+pathQuery, rd)
	} else {
		req, err = http.NewRequestWithContext(ctx, method, c.base+pathQuery, nil)
	}
	if err != nil {
		return nil, err
	}
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	req.Header.Set("User-Agent", "webux-vanguard")
	req.Header.Set("X-Webux-Actor", "vanguard:"+operator)
	if withToken {
		req.Header.Set("X-Webux-Token", c.tok)
		req.Header.Set("X-Webux-Act-As", operator)
	}
	return c.http.Do(req)
}

// Do runs one allowed Webux API call on node id as operator. pathQuery is
// the escaped /api/... path plus any query. The caller closes the body.
func (r *Remote) Do(ctx context.Context, id int64, operator, method, pathQuery, ctype string, body []byte) (*http.Response, error) {
	c, err := r.client(id, operator)
	if err != nil {
		return nil, err
	}
	useToken := !c.hasSession()
	resp, err := c.send(ctx, method, pathQuery, operator, ctype, body, useToken)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusUnauthorized && !useToken {
		// The cached Webux session expired or was revoked: sign in again once.
		resp.Body.Close()
		return c.send(ctx, method, pathQuery, operator, ctype, body, true)
	}
	return resp, nil
}

// DialTerminal opens the node's /ws/terminal as operator. It first checks the
// node honours X-Webux-Act-As: an older Webux would ignore it and start the
// shell as its own (often root) user instead of the operator's.
func (r *Remote) DialTerminal(ctx context.Context, id int64, operator string) (*websocket.Conn, error) {
	c, err := r.client(id, operator)
	if err != nil {
		return nil, err
	}
	pctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	resp, err := c.send(pctx, http.MethodGet, "/api/terminal/settings", operator, "", nil, true)
	if err != nil {
		return nil, err
	}
	resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusUnauthorized:
		return nil, errors.New("node rejected the API token (401)")
	case resp.StatusCode == http.StatusForbidden:
		return nil, fmt.Errorf("node refused to act as %q (is the user in its allowed_users?)", operator)
	case resp.Header.Get("X-Webux-Acting-As") != operator:
		return nil, ErrActAsUnsupported
	}

	u, _ := url.Parse(c.base)
	d := websocket.Dialer{
		Proxy:            nil,
		TLSClientConfig:  pinnedTLS(c.fp),
		HandshakeTimeout: 10 * time.Second,
		NetDialContext:   (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
	}
	h := http.Header{}
	h.Set("User-Agent", "webux-vanguard")
	h.Set("X-Webux-Token", c.tok)
	h.Set("X-Webux-Act-As", operator)
	h.Set("X-Webux-Actor", "vanguard:"+operator)
	conn, wresp, err := d.DialContext(ctx, "wss://"+u.Host+"/ws/terminal", h)
	if err != nil {
		if wresp != nil {
			return nil, fmt.Errorf("terminal: node returned HTTP %d", wresp.StatusCode)
		}
		return nil, err
	}
	return conn, nil
}

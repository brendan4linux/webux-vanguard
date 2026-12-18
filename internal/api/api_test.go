// SPDX-License-Identifier: AGPL-3.0-or-later

package api

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base32"
	"encoding/json"
	"fmt"
	"math/big"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/brendan4linux/webux-vanguard/internal/audit"
	"github.com/brendan4linux/webux-vanguard/internal/auth"
	"github.com/brendan4linux/webux-vanguard/internal/db"
	"github.com/brendan4linux/webux-vanguard/internal/nodes"
	"github.com/brendan4linux/webux-vanguard/internal/secrets"
	"github.com/brendan4linux/webux-vanguard/internal/settings"
)

type harness struct {
	t     *testing.T
	srv   *httptest.Server
	cli   *http.Client
	auth  *auth.Service
	clock time.Time
	s     *Server
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	dir := t.TempDir()
	d, err := db.Open(dir + "/v.db")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Close() })
	if err := db.Migrate(d); err != nil {
		t.Fatal(err)
	}
	box, err := secrets.LoadOrCreate(dir)
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{t: t, clock: time.Unix(1_800_000_000, 0)}
	h.auth = &auth.Service{DB: d, Box: box, IdleTimeout: 30 * time.Minute, MaxLifetime: 12 * time.Hour,
		Now: func() time.Time { return h.clock }}
	store := &nodes.Store{DB: d, Box: box}
	st := &settings.Store{DB: d, Box: box}
	s := &Server{Auth: h.auth, Audit: &audit.Log{DB: d}, Nodes: store,
		Poller:   &nodes.Poller{Store: store, Interval: time.Hour},
		Remote:   &nodes.Remote{Store: store},
		Settings: st, OIDC: &auth.OIDC{},
		Jobs:  &nodes.JobRunner{Store: store, Interval: st.DiscoveryInterval, Timeout: 20 * time.Second},
		WebFS: fstest.MapFS{"index.html": {Data: []byte("<html></html>")}}, Version: "test"}
	h.s = s
	h.srv = httptest.NewTLSServer(s.Handler())
	t.Cleanup(h.srv.Close)
	h.cli = h.newClient()
	return h
}

func (h *harness) newClient() *http.Client {
	c := h.srv.Client()
	jar, _ := cookiejar.New(nil)
	return &http.Client{Transport: c.Transport, Jar: jar}
}

func (h *harness) do(c *http.Client, method, path string, body any, csrf bool) (int, map[string]any) {
	h.t.Helper()
	var rd *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	} else {
		rd = bytes.NewReader(nil)
	}
	req, _ := http.NewRequest(method, h.srv.URL+path, rd)
	req.Header.Set("Content-Type", "application/json")
	if csrf {
		req.Header.Set("X-Requested-With", "vanguard")
	}
	resp, err := c.Do(req)
	if err != nil {
		h.t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	var raw json.RawMessage
	json.NewDecoder(resp.Body).Decode(&raw)
	if len(raw) > 0 && raw[0] == '{' {
		json.Unmarshal(raw, &out)
	} else {
		out = map[string]any{"_raw": string(raw)}
	}
	return resp.StatusCode, out
}

func (h *harness) call(method, path string, body any) (int, map[string]any) {
	return h.do(h.cli, method, path, body, true)
}

func secretFrom(t *testing.T, b32 string) []byte {
	s, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(b32)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// signIn enrols (first time) or verifies 2FA and returns the TOTP secret.
func (h *harness) enrol(c *http.Client, user, pw string) ([]byte, []string) {
	h.t.Helper()
	if code, _ := h.do(c, "POST", "/api/auth/login", map[string]string{"username": user, "password": pw}, true); code != 200 {
		h.t.Fatalf("login %s: %d", user, code)
	}
	code, b := h.do(c, "POST", "/api/auth/2fa/enrol/begin", nil, true)
	if code != 200 {
		h.t.Fatalf("enrol begin: %d %v", code, b)
	}
	secret := secretFrom(h.t, b["secret"].(string))
	code, b = h.do(c, "POST", "/api/auth/2fa/enrol/confirm", map[string]string{"code": auth.GenerateTOTP(secret, h.clock)}, true)
	if code != 200 {
		h.t.Fatalf("enrol confirm: %d %v", code, b)
	}
	var rc []string
	for _, v := range b["recovery_codes"].([]any) {
		rc = append(rc, v.(string))
	}
	return secret, rc
}

func TestLoginEnrolAndTwoFactor(t *testing.T) {
	h := newHarness(t)
	if _, err := h.auth.CreateOperator("admin", "correct-horse-battery", auth.RoleAdmin); err != nil {
		t.Fatal(err)
	}

	if code, _ := h.call("GET", "/api/nodes", nil); code != 401 {
		t.Fatalf("unauthenticated /api/nodes: %d", code)
	}
	if code, _ := h.do(h.cli, "POST", "/api/auth/login", map[string]string{"username": "admin", "password": "correct-horse-battery"}, false); code != 403 {
		t.Fatalf("login without CSRF header should be 403, got %d", code)
	}
	if code, b := h.call("POST", "/api/auth/login", map[string]string{"username": "admin", "password": "nope"}); code != 401 || b["error"] != "invalid username or password" {
		t.Fatalf("bad password: %d %v", code, b)
	}
	if code, b := h.call("POST", "/api/auth/login", map[string]string{"username": "ghost", "password": "nope"}); code != 401 || b["error"] != "invalid username or password" {
		t.Fatalf("unknown user: %d %v", code, b)
	}

	// Password alone must not grant access.
	code, b := h.call("POST", "/api/auth/login", map[string]string{"username": "admin", "password": "correct-horse-battery"})
	if code != 200 || b["needs_enrolment"] != true {
		t.Fatalf("login: %d %v", code, b)
	}
	if code, _ := h.call("GET", "/api/nodes", nil); code != 401 {
		t.Fatalf("pending session reached /api/nodes: %d", code)
	}
	if code, _ := h.call("POST", "/api/auth/2fa/verify", map[string]string{"code": "000000"}); code != 409 {
		t.Fatalf("verify before enrolment should be 409, got %d", code)
	}

	code, b = h.call("POST", "/api/auth/2fa/enrol/begin", nil)
	if code != 200 || !strings.HasPrefix(b["qr"].(string), "data:image/png;base64,") {
		t.Fatalf("enrol begin: %d", code)
	}
	secret := secretFrom(t, b["secret"].(string))
	if code, _ := h.call("POST", "/api/auth/2fa/enrol/confirm", map[string]string{"code": "000000"}); code != 401 {
		t.Fatalf("wrong enrol code: %d", code)
	}
	code, b = h.call("POST", "/api/auth/2fa/enrol/confirm", map[string]string{"code": auth.GenerateTOTP(secret, h.clock)})
	if code != 200 {
		t.Fatalf("enrol confirm: %d %v", code, b)
	}
	recovery := b["recovery_codes"].([]any)
	if len(recovery) != 10 {
		t.Fatalf("want 10 recovery codes, got %d", len(recovery))
	}
	if code, _ := h.call("GET", "/api/me", nil); code != 200 {
		t.Fatalf("/api/me after enrolment: %d", code)
	}

	// Sign out, sign back in with TOTP. Same code in the same step is a replay.
	h.call("POST", "/api/auth/logout", nil)
	if code, _ := h.call("GET", "/api/me", nil); code != 401 {
		t.Fatalf("after logout: %d", code)
	}
	h.call("POST", "/api/auth/login", map[string]string{"username": "admin", "password": "correct-horse-battery"})
	if code, _ := h.call("POST", "/api/auth/2fa/verify", map[string]string{"code": auth.GenerateTOTP(secret, h.clock)}); code != 401 {
		t.Fatalf("replayed TOTP accepted: %d", code)
	}
	h.clock = h.clock.Add(30 * time.Second)
	if code, b := h.call("POST", "/api/auth/2fa/verify", map[string]string{"code": auth.GenerateTOTP(secret, h.clock)}); code != 200 {
		t.Fatalf("TOTP verify: %d %v", code, b)
	}

	// Recovery code works once.
	rc := recovery[0].(string)
	h.call("POST", "/api/auth/logout", nil)
	h.call("POST", "/api/auth/login", map[string]string{"username": "admin", "password": "correct-horse-battery"})
	if code, b := h.call("POST", "/api/auth/2fa/verify", map[string]string{"code": rc}); code != 200 || b["recovery_codes_remaining"].(float64) != 9 {
		t.Fatalf("recovery code: %d %v", code, b)
	}
	h.call("POST", "/api/auth/logout", nil)
	h.call("POST", "/api/auth/login", map[string]string{"username": "admin", "password": "correct-horse-battery"})
	if code, _ := h.call("POST", "/api/auth/2fa/verify", map[string]string{"code": rc}); code != 401 {
		t.Fatalf("reused recovery code accepted: %d", code)
	}

	// Five wrong codes kill the pending session.
	for i := 0; i < 4; i++ {
		h.call("POST", "/api/auth/2fa/verify", map[string]string{"code": "000000"})
	}
	if code, _ := h.call("POST", "/api/auth/2fa/verify", map[string]string{"code": auth.GenerateTOTP(secret, h.clock.Add(30*time.Second))}); code != 401 {
		t.Fatalf("pending session should be dead after 5 failures, got %d", code)
	}
}

func TestAccountLockout(t *testing.T) {
	h := newHarness(t)
	h.auth.CreateOperator("admin", "correct-horse-battery", auth.RoleAdmin)
	for i := 0; i < 5; i++ {
		h.call("POST", "/api/auth/login", map[string]string{"username": "admin", "password": "wrong-password"})
	}
	if code, _ := h.call("POST", "/api/auth/login", map[string]string{"username": "admin", "password": "correct-horse-battery"}); code != 401 {
		t.Fatalf("locked account accepted correct password: %d", code)
	}
	h.clock = h.clock.Add(16 * time.Minute)
	if code, _ := h.call("POST", "/api/auth/login", map[string]string{"username": "admin", "password": "correct-horse-battery"}); code != 200 {
		t.Fatalf("lock should expire: %d", code)
	}
}

// fakeWebux mimics the parts of Webux that Vanguard polls.
// freshCert returns a new self-signed certificate (httptest's default cert is
// shared by every test server, so it can't stand in for a different node).
func freshCert(t *testing.T) tls.Certificate {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "imposter"},
		NotBefore:    time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func fakeWebux(t *testing.T, token string, tokenUses *int32, cert ...tls.Certificate) *httptest.Server {
	mux := http.NewServeMux()
	authed := func(w http.ResponseWriter, r *http.Request) bool {
		if r.Header.Get("X-Webux-Token") == token {
			atomic.AddInt32(tokenUses, 1)
			http.SetCookie(w, &http.Cookie{Name: "webux_session", Value: "jwt", Path: "/", Secure: true, HttpOnly: true})
			return true
		}
		if c, err := r.Cookie("webux_session"); err == nil && c.Value == "jwt" {
			return true
		}
		http.Error(w, `{"error":"unauthorized"}`, 401)
		return false
	}
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<!doctype html><html><head><title>Webux</title></head><body></body></html>`)
	})
	mux.HandleFunc("/api/system/info", func(w http.ResponseWriter, r *http.Request) {
		if authed(w, r) {
			fmt.Fprint(w, `{"hostname":"web-01","distro":"debian","arch":"amd64"}`)
		}
	})
	mux.HandleFunc("/api/system/stats", func(w http.ResponseWriter, r *http.Request) {
		if authed(w, r) {
			fmt.Fprint(w, `{"cpu_percent":12.5,"mem_used_mb":512,"mem_total_mb":2048}`)
		}
	})
	srv := httptest.NewUnstartedServer(mux)
	if len(cert) > 0 {
		srv.TLS = &tls.Config{Certificates: cert}
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

func TestNodeInventoryAndPinnedPolling(t *testing.T) {
	h := newHarness(t)
	h.auth.CreateOperator("admin", "correct-horse-battery", auth.RoleAdmin)
	h.enrol(h.cli, "admin", "correct-horse-battery")

	var uses int32
	node := fakeWebux(t, "node-secret-token", &uses)

	code, b := h.call("POST", "/api/nodes/probe", map[string]string{"url": node.URL})
	if code != 200 {
		t.Fatalf("probe: %d %v", code, b)
	}
	fp := b["cert"].(map[string]any)["fingerprint"].(string)
	if want := nodes.Fingerprint(node.Certificate()); fp != want {
		t.Fatalf("probe fingerprint %s != %s", fp, want)
	}

	if code, b := h.call("POST", "/api/nodes", map[string]any{"name": "web-01", "url": "http://x", "fingerprint": fp, "token": "t"}); code != 400 {
		t.Fatalf("http URL should be refused: %d %v", code, b)
	}
	code, b = h.call("POST", "/api/nodes", map[string]any{
		"name": "web-01", "url": node.URL, "fingerprint": fp, "token": "node-secret-token", "tags": []string{"Prod", "web"},
	})
	if code != 201 {
		t.Fatalf("create node: %d %v", code, b)
	}
	if _, leaked := b["token"]; leaked {
		t.Fatal("node token returned by API")
	}
	id := int(b["id"].(float64))

	code, b = h.call("POST", fmt.Sprintf("/api/nodes/%d/poll", id), nil)
	if code != 200 || b["status"] != "online" {
		t.Fatalf("poll: %d %v", code, b)
	}
	if b["info"].(map[string]any)["hostname"] != "web-01" {
		t.Fatalf("info not stored: %v", b["info"])
	}
	h.call("POST", fmt.Sprintf("/api/nodes/%d/poll", id), nil)
	if n := atomic.LoadInt32(&uses); n != 1 {
		t.Fatalf("expected the Webux session cookie to be reused (1 token use), got %d", n)
	}

	// A node whose certificate doesn't match the pin must not be trusted.
	other := fakeWebux(t, "node-secret-token", &uses, freshCert(t))
	code, b = h.call("POST", "/api/nodes", map[string]any{
		"name": "imposter", "url": other.URL, "fingerprint": fp, "token": "node-secret-token",
	})
	if code != 201 {
		t.Fatalf("create imposter: %d %v", code, b)
	}
	code, b = h.call("POST", fmt.Sprintf("/api/nodes/%d/poll", int(b["id"].(float64))), nil)
	if b["status"] != "error" || !strings.Contains(b["last_error"].(string), "fingerprint") {
		t.Fatalf("pin mismatch not detected: %v", b)
	}

	// A non-admin operator can read the fleet but not change it.
	h.auth.CreateOperator("viewer", "another-long-password", auth.RoleOperator)
	vc := h.newClient()
	h.clock = h.clock.Add(time.Minute)
	h.enrol(vc, "viewer", "another-long-password")
	if code, _ := h.do(vc, "GET", "/api/nodes", nil, true); code != 200 {
		t.Fatalf("operator list nodes: %d", code)
	}
	if code, _ := h.do(vc, "DELETE", fmt.Sprintf("/api/nodes/%d", id), nil, true); code != 403 {
		t.Fatalf("operator delete node should be 403, got %d", code)
	}
	if code, _ := h.do(vc, "GET", "/api/audit", nil, true); code != 403 {
		t.Fatalf("operator audit should be 403, got %d", code)
	}

	// Audit captured the enrolment.
	resp, _ := h.cli.Get(h.srv.URL + "/api/audit")
	var entries []audit.Entry
	json.NewDecoder(resp.Body).Decode(&entries)
	resp.Body.Close()
	found := false
	for _, e := range entries {
		if e.Action == "node.create" && e.Target == "web-01" && e.Operator == "admin" {
			found = true
		}
	}
	if !found {
		t.Fatal("node.create not in audit log")
	}
	_ = context.Background
}

func TestSharedCredentialDiscoveryAndBulkEnrol(t *testing.T) {
	h := newHarness(t)
	h.auth.CreateOperator("admin", "correct-horse-battery", auth.RoleAdmin)
	h.enrol(h.cli, "admin", "correct-horse-battery")

	var uses int32
	node := fakeWebux(t, "fleet-wide-token", &uses)
	nodeURL, _ := url.Parse(node.URL)
	port, _ := strconv.Atoi(nodeURL.Port())

	code, b := h.call("POST", "/api/credentials", map[string]string{"name": "fleet-sso", "token": "fleet-wide-token"})
	if code != 201 {
		t.Fatalf("create credential: %d %v", code, b)
	}
	if _, leaked := b["token"]; leaked {
		t.Fatal("credential token returned")
	}
	credID := b["id"].(float64)

	// Discovery: anonymous, finds the fake Webux on loopback.
	code, b = h.call("POST", "/api/nodes/discover", map[string]any{"targets": "127.0.0.1", "ports": []int{port}})
	if code != 200 {
		t.Fatalf("discover: %d %v", code, b)
	}
	cands := b["candidates"].([]any)
	if len(cands) != 1 {
		t.Fatalf("want 1 candidate, got %v", cands)
	}
	c := cands[0].(map[string]any)
	if c["is_webux"] != true || c["url"] != node.URL {
		t.Fatalf("candidate: %v", c)
	}
	if atomic.LoadInt32(&uses) != 0 {
		t.Fatal("discovery must not send the token")
	}
	fp := c["cert"].(map[string]any)["fingerprint"].(string)

	// Import file preview flags a wrong fingerprint.
	body := &bytes.Buffer{}
	mw := multipart.NewWriter(body)
	fw, _ := mw.CreateFormFile("file", "servers.csv")
	fmt.Fprintf(fw, "name,url,fingerprint\nweb-a,%s,%s\nweb-b,%s,%s\n", node.URL, fp, node.URL, strings.Repeat("ab", 32))
	mw.Close()
	req, _ := http.NewRequest("POST", h.srv.URL+"/api/nodes/import/parse", body)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("X-Requested-With", "vanguard")
	resp, err := h.cli.Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("import parse: %v %v", err, resp.StatusCode)
	}
	var preview struct{ Candidates []nodes.Candidate }
	json.NewDecoder(resp.Body).Decode(&preview)
	resp.Body.Close()
	if len(preview.Candidates) != 2 || preview.Candidates[0].Error != "" || !strings.Contains(preview.Candidates[1].Error, "does not match") {
		t.Fatalf("preview: %+v", preview.Candidates)
	}

	// Bulk enrol with the shared credential.
	code, b = h.call("POST", "/api/nodes/bulk", map[string]any{
		"credential_id": credID,
		"nodes": []map[string]any{
			{"name": "web-a", "url": node.URL, "fingerprint": fp, "tags": []string{"lab"}},
			{"name": "web-a", "url": node.URL, "fingerprint": fp},
		},
	})
	if code != 200 || b["created"].(float64) != 1 {
		t.Fatalf("bulk: %d %v", code, b)
	}
	id := int(b["results"].([]any)[0].(map[string]any)["node"].(map[string]any)["id"].(float64))
	code, b = h.call("POST", fmt.Sprintf("/api/nodes/%d/poll", id), nil)
	if b["status"] != "online" || b["credential_name"] != "fleet-sso" {
		t.Fatalf("poll via credential: %v", b)
	}

	// Rotating the credential changes the token every node uses.
	h.call("PUT", fmt.Sprintf("/api/credentials/%d", int(credID)), map[string]string{"name": "fleet-sso", "token": "rotated-token"})
	time.Sleep(300 * time.Millisecond) // let the async PollAll finish
	code, b = h.call("POST", fmt.Sprintf("/api/nodes/%d/poll", id), nil)
	if b["status"] != "error" || !strings.Contains(b["last_error"].(string), "401") {
		t.Fatalf("after rotation the old cookie session/token should not be used: %v", b)
	}

	// A credential in use can't be deleted.
	if code, _ := h.call("DELETE", fmt.Sprintf("/api/credentials/%d", int(credID)), nil); code != 400 {
		t.Fatalf("delete in-use credential: %d", code)
	}
}

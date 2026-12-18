// SPDX-License-Identifier: AGPL-3.0-or-later

package api

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/brendan4linux/webux-vanguard/internal/auth"
)

func waitJobIdle(t *testing.T, h *harness, id int) map[string]any {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		_, b := h.call("GET", fmt.Sprintf("/api/discovery/jobs/%d", id), nil)
		if b["running"] == false && b["last_status"] != "" {
			return b
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("discovery job did not finish")
	return nil
}

func TestDiscoveryJobsAndInterval(t *testing.T) {
	h := newHarness(t)
	h.auth.CreateOperator("admin", "correct-horse-battery", auth.RoleAdmin)
	h.enrol(h.cli, "admin", "correct-horse-battery")

	var uses int32
	node := fakeWebux(t, "tok", &uses)
	u, _ := url.Parse(node.URL)
	port, _ := strconv.Atoi(u.Port())

	// Defaults: 6 hours.
	code, b := h.call("GET", "/api/settings", nil)
	if code != 200 || b["discovery"].(map[string]any)["interval_minutes"].(float64) != 360 {
		t.Fatalf("settings: %d %v", code, b)
	}
	if b["mfa"].(map[string]any)["provider"] != "local" {
		t.Fatalf("default provider: %v", b["mfa"])
	}

	if code, _ := h.call("POST", "/api/discovery/jobs", map[string]any{"name": "lab", "targets": "10.0.0.0/8"}); code != 400 {
		t.Fatalf("oversized range accepted: %d", code)
	}
	code, b = h.call("POST", "/api/discovery/jobs", map[string]any{"name": "lab", "targets": "127.0.0.1", "ports": []int{port}})
	if code != 201 || b["running"] != true {
		t.Fatalf("create job: %d %v", code, b)
	}
	id := int(b["id"].(float64))
	if code, _ := h.call("POST", "/api/discovery/jobs", map[string]any{"name": "LAB", "targets": "127.0.0.1"}); code != 400 {
		t.Fatalf("duplicate job name accepted: %d", code)
	}

	j := waitJobIdle(t, h, id)
	if j["last_status"] != "ok" || j["last_webux"].(float64) != 1 || j["new"].(float64) != 1 {
		t.Fatalf("job result: %v", j)
	}
	res := j["results"].([]any)
	if len(res) != 1 || res[0].(map[string]any)["url"] != node.URL {
		t.Fatalf("results: %v", res)
	}
	if uses != 0 {
		t.Fatal("discovery job sent a token")
	}
	last := int64(j["last_run_at"].(float64))
	if int64(j["next_run_at"].(float64)) != last+6*3600 {
		t.Fatalf("next run: %v (last %d)", j["next_run_at"], last)
	}

	// Interval change applies to the schedule straight away.
	if code, _ := h.call("PUT", "/api/settings", map[string]any{"discovery": map[string]int{"interval_minutes": 5}}); code != 400 {
		t.Fatalf("5 minute interval accepted: %d", code)
	}
	if code, _ := h.call("PUT", "/api/settings", map[string]any{"discovery": map[string]int{"interval_minutes": 60}}); code != 200 {
		t.Fatalf("set interval: %d", code)
	}
	_, b = h.call("GET", "/api/discovery/jobs", nil)
	if b["interval_minutes"].(float64) != 60 || int64(b["jobs"].([]any)[0].(map[string]any)["next_run_at"].(float64)) != last+3600 {
		t.Fatalf("after interval change: %v", b)
	}

	// Enrolled servers stop counting as new.
	code, cb := h.call("POST", "/api/credentials", map[string]string{"name": "fleet", "token": "tok"})
	if code != 201 {
		t.Fatal(cb)
	}
	fp := res[0].(map[string]any)["cert"].(map[string]any)["fingerprint"]
	h.call("POST", "/api/nodes/bulk", map[string]any{"credential_id": cb["id"], "nodes": []map[string]any{{"name": "web-1", "url": node.URL, "fingerprint": fp}}})
	_, b = h.call("GET", fmt.Sprintf("/api/discovery/jobs/%d", id), nil)
	if b["new"].(float64) != 0 || b["results"].([]any)[0].(map[string]any)["existing"] != "web-1" {
		t.Fatalf("after enrol: %v", b)
	}

	// Paused jobs are not scheduled; RunDue skips them and jobs not yet due.
	off := false
	if code, b := h.call("PUT", fmt.Sprintf("/api/discovery/jobs/%d", id), map[string]any{"enabled": off}); code != 200 || b["next_run_at"].(float64) != 0 {
		t.Fatalf("pause: %d %v", code, b)
	}
	h.s.Jobs.RunDue(context.Background())
	if _, b := h.call("GET", fmt.Sprintf("/api/discovery/jobs/%d", id), nil); int64(b["last_run_at"].(float64)) != last {
		t.Fatal("paused job ran")
	}

	// Interval off: nothing scheduled.
	h.call("PUT", "/api/settings", map[string]any{"discovery": map[string]int{"interval_minutes": 0}})
	on := true
	h.call("PUT", fmt.Sprintf("/api/discovery/jobs/%d", id), map[string]any{"enabled": on})
	if _, b := h.call("GET", "/api/discovery/jobs", nil); b["jobs"].([]any)[0].(map[string]any)["next_run_at"].(float64) != 0 {
		t.Fatalf("interval off still schedules: %v", b)
	}

	// Manual run works regardless; deleting removes it.
	if code, _ := h.call("POST", fmt.Sprintf("/api/discovery/jobs/%d/run", id), nil); code != 202 {
		t.Fatalf("run now: %d", code)
	}
	waitJobIdle(t, h, id)
	if code, _ := h.call("DELETE", fmt.Sprintf("/api/discovery/jobs/%d", id), nil); code != 200 {
		t.Fatalf("delete: %d", code)
	}
	if code, _ := h.call("GET", fmt.Sprintf("/api/discovery/jobs/%d", id), nil); code != 404 {
		t.Fatalf("deleted job still there: %d", code)
	}

	// Operators can't see or change any of this.
	h.auth.CreateOperator("viewer", "correct-horse-battery", auth.RoleOperator)
	vc := h.newClient()
	h.enrol(vc, "viewer", "correct-horse-battery")
	for _, p := range []string{"/api/settings", "/api/discovery/jobs"} {
		if code, _ := h.do(vc, "GET", p, nil, true); code != 403 {
			t.Fatalf("operator GET %s: %d", p, code)
		}
	}
}

// fakeIdP is a minimal OpenID Connect provider: discovery, JWKS and a token
// endpoint that checks PKCE and signs an ID token for whatever the test
// "signed in" as.
type fakeIdP struct {
	*httptest.Server
	key *rsa.PrivateKey

	mu    sync.Mutex
	codes map[string]idpGrant
}

type idpGrant struct {
	nonce, challenge, email string
}

func newFakeIdP(t *testing.T) *fakeIdP {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	f := &fakeIdP{key: key, codes: map[string]idpGrant{}}
	mux := http.NewServeMux()
	f.Server = httptest.NewTLSServer(mux)
	t.Cleanup(f.Close)
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{
			"issuer": f.URL, "authorization_endpoint": f.URL + "/authorize", "token_endpoint": f.URL + "/token",
			"jwks_uri": f.URL + "/keys", "id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		f.mu.Lock()
		g, ok := f.codes[r.Form.Get("code")]
		sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
		ok = ok && base64.RawURLEncoding.EncodeToString(sum[:]) == g.challenge
		if ok {
			delete(f.codes, r.Form.Get("code")) // single use
		}
		f.mu.Unlock()
		if !ok {
			w.WriteHeader(400)
			json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant"})
			return
		}
		cid, _, _ := r.BasicAuth()
		if cid == "" {
			cid = r.Form.Get("client_id")
		}
		sig, _ := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key},
			(&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "k1"))
		claims, _ := json.Marshal(map[string]any{
			"iss": f.URL, "aud": cid, "sub": "u-" + g.email, "email": g.email, "email_verified": true,
			"nonce": g.nonce, "iat": time.Now().Unix(), "exp": time.Now().Add(5 * time.Minute).Unix(),
		})
		w.Header().Set("Content-Type", "application/json")
		jws, _ := sig.Sign(claims)
		idt, _ := jws.CompactSerialize()
		json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "token_type": "Bearer", "id_token": idt, "expires_in": 300})
	})
	return f
}

// signIn plays the IdP's login page: the user authenticates as email and is
// redirected back with a code. Returns the callback URL.
func (f *fakeIdP) signIn(t *testing.T, authURL, email string) string {
	t.Helper()
	u, err := url.Parse(authURL)
	if err != nil || !strings.HasPrefix(authURL, f.URL+"/authorize") {
		t.Fatalf("auth URL %q", authURL)
	}
	q := u.Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("nonce") == "" || q.Get("prompt") != "login" {
		t.Fatalf("auth request missing PKCE/nonce/prompt: %v", q)
	}
	code := "c-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	f.mu.Lock()
	f.codes[code] = idpGrant{nonce: q.Get("nonce"), challenge: q.Get("code_challenge"), email: email}
	f.mu.Unlock()
	return q.Get("redirect_uri") + "?code=" + code + "&state=" + url.QueryEscape(q.Get("state"))
}

func TestOktaSecondFactor(t *testing.T) {
	h := newHarness(t)
	idp := newFakeIdP(t)
	h.s.OIDC.Client = idp.Client()

	h.auth.CreateOperator("admin", "correct-horse-battery", auth.RoleAdmin)
	h.enrol(h.cli, "admin", "correct-horse-battery")
	alice, _ := h.auth.CreateOperator("alice", "correct-horse-battery", auth.RoleOperator)
	h.auth.CreateOperator("bob", "correct-horse-battery", auth.RoleOperator)

	// Okta needs issuer + client ID + secret, and the issuer must answer.
	if code, _ := h.call("PUT", "/api/settings", map[string]any{"mfa": map[string]any{"provider": "okta", "okta": map[string]string{"issuer": idp.URL, "client_id": "vg"}}}); code != 400 {
		t.Fatalf("okta without secret accepted: %d", code)
	}
	if code, _ := h.call("PUT", "/api/settings", map[string]any{"mfa": map[string]any{"provider": "okta",
		"okta": map[string]string{"issuer": "https://127.0.0.1:1", "client_id": "vg", "client_secret": "s3cret"}}}); code != 400 {
		t.Fatalf("unreachable issuer accepted: %d", code)
	}
	code, b := h.call("PUT", "/api/settings", map[string]any{"mfa": map[string]any{"provider": "okta",
		"okta": map[string]string{"issuer": idp.URL, "client_id": "vg", "client_secret": "s3cret"}}})
	if code != 200 {
		t.Fatalf("save okta: %d %v", code, b)
	}
	okta := b["mfa"].(map[string]any)["okta"].(map[string]any)
	if okta["has_secret"] != true || strings.Contains(fmt.Sprint(b), "s3cret") {
		t.Fatalf("secret handling: %v", b)
	}
	// Saving again with a blank secret keeps it.
	if code, b := h.call("PUT", "/api/settings", map[string]any{"mfa": map[string]any{"provider": "okta",
		"okta": map[string]string{"issuer": idp.URL, "client_id": "vg"}}}); code != 200 {
		t.Fatalf("resave: %d %v", code, b)
	}

	h.call("PUT", fmt.Sprintf("/api/operators/%d/idp-email", alice.ID), map[string]string{"email": "Alice@Example.com"})

	// bob has no linked identity: still TOTP enrolment.
	bc := h.newClient()
	if _, b := h.do(bc, "POST", "/api/auth/login", map[string]string{"username": "bob", "password": "correct-horse-battery"}, true); b["mfa_method"] != "totp" || b["needs_enrolment"] != true {
		t.Fatalf("bob: %v", b)
	}

	// alice must use Okta; TOTP endpoints are closed to her.
	ac := h.newClient()
	_, b = h.do(ac, "POST", "/api/auth/login", map[string]string{"username": "alice", "password": "correct-horse-battery"}, true)
	if b["mfa_method"] != "okta" || b["needs_enrolment"] != false || b["idp_email"] != "alice@example.com" {
		t.Fatalf("alice login: %v", b)
	}
	if code, _ := h.do(ac, "POST", "/api/auth/2fa/enrol/begin", nil, true); code != 409 {
		t.Fatalf("TOTP enrol open to IdP-bound operator: %d", code)
	}
	if code, _ := h.do(ac, "POST", "/api/auth/2fa/verify", map[string]string{"code": "123456"}, true); code != 409 {
		t.Fatalf("TOTP verify open to IdP-bound operator: %d", code)
	}

	// The IdP redirect arrives without cookies (SameSite=Strict, cross-site).
	noCookies := &http.Client{Transport: h.srv.Client().Transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	callback := func(u string) string {
		t.Helper()
		resp, err := noCookies.Get(u)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 303 {
			t.Fatalf("callback status %d", resp.StatusCode)
		}
		return resp.Header.Get("Location")
	}
	start := func(c *http.Client) string {
		t.Helper()
		code, b := h.do(c, "POST", "/api/auth/oidc/start", nil, true)
		if code != 200 {
			t.Fatalf("start: %d %v", code, b)
		}
		return b["url"].(string)
	}

	// Wrong account at the IdP.
	loc := callback(idp.signIn(t, start(ac), "mallory@example.com"))
	if !strings.Contains(loc, "oidc_error=") {
		t.Fatalf("wrong account accepted: %s", loc)
	}
	if code, _ := h.do(ac, "POST", "/api/auth/oidc/complete", nil, true); code != 401 {
		t.Fatalf("complete after wrong account: %d", code)
	}

	// Right account, but completed from a different browser session: no.
	authURL := start(ac)
	if !strings.HasPrefix(authURL, idp.URL) || !strings.Contains(authURL, url.QueryEscape(h.srv.URL+"/api/auth/oidc/callback")) {
		t.Fatalf("auth URL redirect: %s", authURL)
	}
	if loc := callback(idp.signIn(t, authURL, "alice@example.com")); loc != "/#/?oidc=ok" {
		t.Fatalf("callback: %s", loc)
	}
	other := h.newClient()
	h.do(other, "POST", "/api/auth/login", map[string]string{"username": "alice", "password": "correct-horse-battery"}, true)
	if code, _ := h.do(other, "POST", "/api/auth/oidc/complete", nil, true); code != 401 {
		t.Fatalf("other session completed alice's sign-in: %d", code)
	}
	// The original session completes, once.
	if code, b := h.do(ac, "POST", "/api/auth/oidc/complete", nil, true); code != 200 || b["stage"] != "full" {
		t.Fatalf("complete: %d %v", code, b)
	}
	if code, _ := h.do(ac, "GET", "/api/me", nil, true); code != 200 {
		t.Fatalf("/me after Okta sign-in: %d", code)
	}

	// A state can't be replayed.
	u := idp.signIn(t, start(other), "alice@example.com")
	callback(u)
	if loc := callback(u); !strings.Contains(loc, "oidc_error=") {
		t.Fatalf("replayed callback: %s", loc)
	}

	// Break-glass: back to local and alice enrolls TOTP like everyone else.
	if err := h.s.Settings.ResetMFA(); err != nil {
		t.Fatal(err)
	}
	if _, b := h.do(h.newClient(), "POST", "/api/auth/login", map[string]string{"username": "alice", "password": "correct-horse-battery"}, true); b["mfa_method"] != "totp" {
		t.Fatalf("after reset: %v", b)
	}
}

func TestEmailDomainMapsOperators(t *testing.T) {
	h := newHarness(t)
	idp := newFakeIdP(t)
	h.s.OIDC.Client = idp.Client()
	h.auth.CreateOperator("admin", "correct-horse-battery", auth.RoleAdmin)
	h.enrol(h.cli, "admin", "correct-horse-battery")
	h.auth.CreateOperator("carol", "correct-horse-battery", auth.RoleOperator)

	code, b := h.call("PUT", "/api/settings", map[string]any{"mfa": map[string]any{"provider": "okta", "email_domain": "@Corp.Example",
		"okta": map[string]string{"issuer": idp.URL, "client_id": "vg", "client_secret": "x"}}})
	if code != 200 || b["mfa_info"].(map[string]any)["operators_on_idp"].(float64) != 2 {
		t.Fatalf("settings: %d %v", code, b)
	}
	cc := h.newClient()
	if _, b := h.do(cc, "POST", "/api/auth/login", map[string]string{"username": "carol", "password": "correct-horse-battery"}, true); b["idp_email"] != "carol@corp.example" {
		t.Fatalf("derived email: %v", b)
	}
}

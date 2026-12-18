// SPDX-License-Identifier: AGPL-3.0-or-later

package auth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

// OIDC runs the second factor through an external identity provider (Okta
// or Google) with the OpenID Connect authorization code flow + PKCE.
//
// The flow is bound to the password-stage session that started it:
//  1. Begin (session at stage "password") stores state, nonce and PKCE
//     verifier under a random state value and returns the IdP URL.
//  2. Callback (a cross-site redirect, so the SameSite=Strict session cookie
//     is not sent) exchanges the code, verifies the ID token and checks the
//     signed-in identity is the one expected for that operator. The result is
//     parked against the session's token hash.
//  3. Complete (same-site request from the SPA, carrying the cookie) claims
//     the parked result for that exact session and upgrades it.
//
// So a code from someone else's browser can't upgrade this session, and a
// session can't be upgraded without the browser that holds its cookie.
type OIDC struct {
	// Client is used to reach the IdP (nil = a default client with a 15s
	// timeout that honours HTTPS_PROXY). Tests point it at a fake IdP.
	Client *http.Client

	mu        sync.Mutex
	pending   map[string]*oidcPending  // by state
	verified  map[string]*oidcVerified // by session token hash
	providers map[string]cachedProvider
}

type cachedProvider struct {
	p  *oidc.Provider
	at time.Time
}

type oidcPending struct {
	OIDCRequest
	nonce, verifier string
	expires         time.Time
}

type oidcVerified struct {
	operatorID int64
	email      string
	provider   string
	expires    time.Time
}

// OIDCRequest describes one sign-in attempt.
type OIDCRequest struct {
	SessionHash  string
	OperatorID   int64
	Expected     string // email the IdP must return (compared case-insensitively)
	Provider     string // okta | google
	Issuer       string
	ClientID     string
	ClientSecret string
	HostedDomain string // Google Workspace domain ("hd" claim), optional
	RedirectURL  string
}

// OIDCResult is what the callback learned.
type OIDCResult struct {
	SessionHash string
	OperatorID  int64
	Email       string
	Provider    string
}

var defaultIdPClient = &http.Client{Timeout: 15 * time.Second}

const (
	oidcFlowTTL   = 10 * time.Minute
	oidcResultTTL = 2 * time.Minute
)

func randString(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func (o *OIDC) ctx(ctx context.Context) context.Context {
	c := o.Client
	if c == nil {
		c = defaultIdPClient
	}
	return oidc.ClientContext(ctx, c)
}

func (o *OIDC) provider(ctx context.Context, issuer string) (*oidc.Provider, error) {
	o.mu.Lock()
	if c, ok := o.providers[issuer]; ok && time.Since(c.at) < time.Hour {
		o.mu.Unlock()
		return c.p, nil
	}
	o.mu.Unlock()
	// The provider keeps this context for fetching signing keys later, so
	// it must not be cancelled when this request ends.
	p, err := oidc.NewProvider(o.ctx(context.WithoutCancel(ctx)), issuer)
	if err != nil {
		return nil, fmt.Errorf("could not reach identity provider %s: %w", issuer, err)
	}
	o.mu.Lock()
	if o.providers == nil {
		o.providers = map[string]cachedProvider{}
	}
	o.providers[issuer] = cachedProvider{p, time.Now()}
	o.mu.Unlock()
	return p, nil
}

// Check fetches the issuer's discovery document, to validate settings.
func (o *OIDC) Check(ctx context.Context, issuer string) error {
	o.mu.Lock()
	delete(o.providers, issuer)
	o.mu.Unlock()
	_, err := o.provider(ctx, issuer)
	return err
}

func (o *OIDC) config(p *oidc.Provider, req OIDCRequest) *oauth2.Config {
	return &oauth2.Config{
		ClientID: req.ClientID, ClientSecret: req.ClientSecret,
		Endpoint: p.Endpoint(), RedirectURL: req.RedirectURL,
		Scopes: []string{oidc.ScopeOpenID, "email", "profile"},
	}
}

func (o *OIDC) prune() {
	now := time.Now()
	for k, v := range o.pending {
		if now.After(v.expires) {
			delete(o.pending, k)
		}
	}
	for k, v := range o.verified {
		if now.After(v.expires) {
			delete(o.verified, k)
		}
	}
}

// Begin starts a sign-in and returns the URL to send the browser to.
func (o *OIDC) Begin(ctx context.Context, req OIDCRequest) (string, error) {
	p, err := o.provider(ctx, req.Issuer)
	if err != nil {
		return "", err
	}
	st := &oidcPending{OIDCRequest: req, nonce: randString(24), verifier: oauth2.GenerateVerifier(),
		expires: time.Now().Add(oidcFlowTTL)}
	state := randString(24)
	o.mu.Lock()
	o.prune()
	if o.pending == nil {
		o.pending = map[string]*oidcPending{}
	}
	// One flow per session at a time.
	for k, v := range o.pending {
		if v.SessionHash == req.SessionHash {
			delete(o.pending, k)
		}
	}
	o.pending[state] = st
	o.mu.Unlock()

	opts := []oauth2.AuthCodeOption{
		oauth2.S256ChallengeOption(st.verifier), oidc.Nonce(st.nonce),
		oauth2.SetAuthURLParam("login_hint", req.Expected),
	}
	switch req.Provider {
	case "okta":
		// Make Okta authenticate (and apply its MFA policy) now, rather than
		// reuse an existing Okta browser session.
		opts = append(opts, oauth2.SetAuthURLParam("prompt", "login"))
	case "google":
		opts = append(opts, oauth2.SetAuthURLParam("prompt", "select_account"))
		if req.HostedDomain != "" {
			opts = append(opts, oauth2.SetAuthURLParam("hd", req.HostedDomain))
		}
	}
	return o.config(p, req).AuthCodeURL(state, opts...), nil
}

// Errors from Callback that are safe to show the user.
var (
	ErrOIDCExpired  = errors.New("this sign-in link has expired or was already used; sign in again")
	ErrOIDCIdentity = errors.New("the account you signed in with is not the one linked to this operator")
)

// Callback finishes the code exchange. The result is parked for Complete.
func (o *OIDC) Callback(ctx context.Context, state, code string) (*OIDCResult, error) {
	o.mu.Lock()
	st, ok := o.pending[state]
	delete(o.pending, state)
	o.mu.Unlock()
	if !ok || time.Now().After(st.expires) || state == "" {
		return nil, ErrOIDCExpired
	}
	res := &OIDCResult{SessionHash: st.SessionHash, OperatorID: st.OperatorID, Provider: st.Provider}
	p, err := o.provider(ctx, st.Issuer)
	if err != nil {
		return res, err
	}
	ctx, cancel := context.WithTimeout(o.ctx(ctx), 15*time.Second)
	defer cancel()
	tok, err := o.config(p, st.OIDCRequest).Exchange(ctx, code, oauth2.VerifierOption(st.verifier))
	if err != nil {
		return res, fmt.Errorf("code exchange failed: %w", err)
	}
	raw, _ := tok.Extra("id_token").(string)
	if raw == "" {
		return res, errors.New("identity provider returned no ID token")
	}
	idt, err := p.Verifier(&oidc.Config{ClientID: st.ClientID}).Verify(ctx, raw)
	if err != nil {
		return res, fmt.Errorf("ID token rejected: %w", err)
	}
	if idt.Nonce != st.nonce {
		return res, errors.New("ID token nonce mismatch")
	}
	var claims struct {
		Email         string `json:"email"`
		EmailVerified *bool  `json:"email_verified"`
		HD            string `json:"hd"`
	}
	if err := idt.Claims(&claims); err != nil {
		return res, err
	}
	res.Email = claims.Email
	if err := checkIdentity(st.OIDCRequest, claims.Email, claims.EmailVerified, claims.HD); err != nil {
		return res, err
	}
	o.mu.Lock()
	if o.verified == nil {
		o.verified = map[string]*oidcVerified{}
	}
	o.verified[st.SessionHash] = &oidcVerified{operatorID: st.OperatorID, email: claims.Email,
		provider: st.Provider, expires: time.Now().Add(oidcResultTTL)}
	o.mu.Unlock()
	return res, nil
}

// checkIdentity compares the IdP's claims with what the operator must be.
func checkIdentity(req OIDCRequest, email string, verified *bool, hd string) error {
	if email == "" {
		return errors.New("identity provider did not return an email address (is the email scope allowed?)")
	}
	// Google always sends email_verified; Okta does for the email scope.
	if verified != nil && !*verified {
		return errors.New("that account's email address is not verified")
	}
	if verified == nil && req.Provider == "google" {
		return errors.New("Google did not confirm the email address")
	}
	if req.HostedDomain != "" && !strings.EqualFold(hd, req.HostedDomain) {
		return fmt.Errorf("sign in with a %s Google Workspace account", req.HostedDomain)
	}
	if !strings.EqualFold(strings.TrimSpace(email), strings.TrimSpace(req.Expected)) {
		return ErrOIDCIdentity
	}
	return nil
}

// Complete claims a verified result for this session. The result can be
// used once.
func (o *OIDC) Complete(sessionHash string, operatorID int64) (email, provider string, ok bool) {
	o.mu.Lock()
	defer o.mu.Unlock()
	v, found := o.verified[sessionHash]
	delete(o.verified, sessionHash)
	if !found || time.Now().After(v.expires) || v.operatorID != operatorID {
		return "", "", false
	}
	return v.email, v.provider, true
}

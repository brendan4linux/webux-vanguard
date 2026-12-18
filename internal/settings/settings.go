// SPDX-License-Identifier: AGPL-3.0-or-later

// Package settings keeps the options admins change at runtime from the
// Settings page (as opposed to config.yaml, which needs a restart): the
// discovery job interval and the second-factor provider.
package settings

import (
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/mail"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/brendan4linux/webux-vanguard/internal/secrets"
)

// Second-factor providers.
const (
	ProviderLocal  = "local"  // Vanguard's own TOTP + recovery codes (default)
	ProviderOkta   = "okta"   // OpenID Connect against an Okta org / auth server
	ProviderGoogle = "google" // OpenID Connect against Google accounts
)

// GoogleIssuer is Google's fixed OpenID Connect issuer.
const GoogleIssuer = "https://accounts.google.com"

// Discovery interval bounds. 0 turns scheduled runs off.
const (
	DefaultDiscoveryInterval = 6 * time.Hour
	MinDiscoveryInterval     = 15 * time.Minute
	MaxDiscoveryInterval     = 7 * 24 * time.Hour
)

// IdP is one external provider's OpenID Connect client registration.
type IdP struct {
	Issuer       string `json:"issuer"` // Okta only; Google is fixed
	ClientID     string `json:"client_id"`
	HasSecret    bool   `json:"has_secret"`
	HostedDomain string `json:"hosted_domain,omitempty"` // Google Workspace domain the account must belong to
	secret       string
}

// Secret returns the decrypted client secret.
func (i IdP) Secret() string { return i.secret }

// MFA is the second-factor configuration.
type MFA struct {
	Provider string `json:"provider"`
	// PublicURL is how browsers reach Vanguard (for the IdP redirect URI).
	// Empty = taken from the request's Host.
	PublicURL string `json:"public_url"`
	// EmailDomain, if set, gives operators without their own IdP email the
	// identity username@EmailDomain.
	EmailDomain string `json:"email_domain"`
	Okta        IdP    `json:"okta"`
	Google      IdP    `json:"google"`
}

// Active returns the selected external provider's registration, or nil for local TOTP.
func (m *MFA) Active() *IdP {
	switch m.Provider {
	case ProviderOkta:
		return &m.Okta
	case ProviderGoogle:
		return &m.Google
	}
	return nil
}

// IssuerURL is the OIDC issuer of the active provider.
func (m *MFA) IssuerURL() string {
	if m.Provider == ProviderGoogle {
		return GoogleIssuer
	}
	return m.Okta.Issuer
}

// ProviderName is for display.
func ProviderName(p string) string {
	switch p {
	case ProviderOkta:
		return "Okta"
	case ProviderGoogle:
		return "Google"
	}
	return "Authenticator app"
}

// Store reads and writes the settings table. Values are cached; every write
// goes through Store so the cache stays right.
type Store struct {
	DB  *sql.DB
	Box *secrets.Box

	mu    sync.Mutex
	cache map[string]string
}

func (s *Store) load() error {
	if s.cache != nil {
		return nil
	}
	rows, err := s.DB.Query(`SELECT key, value FROM settings`)
	if err != nil {
		return err
	}
	defer rows.Close()
	m := map[string]string{}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			return err
		}
		m[k] = v
	}
	if err := rows.Err(); err != nil {
		return err
	}
	s.cache = m
	return nil
}

func (s *Store) get(key string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.load(); err != nil {
		return "", false
	}
	v, ok := s.cache[key]
	return v, ok
}

func (s *Store) setMany(kv map[string]string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.DB.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for k, v := range kv {
		if _, err := tx.Exec(`INSERT INTO settings (key, value) VALUES (?, ?)
			ON CONFLICT(key) DO UPDATE SET value = excluded.value`, k, v); err != nil {
			return err
		}
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	s.cache = nil
	return nil
}

// ── Discovery ──────────────────────────────────────────────────────────────

// DiscoveryInterval is how often saved discovery jobs rerun; 0 = never.
func (s *Store) DiscoveryInterval() time.Duration {
	v, ok := s.get("discovery.interval_minutes")
	if !ok {
		return DefaultDiscoveryInterval
	}
	m, err := strconv.Atoi(v)
	if err != nil || m < 0 {
		return DefaultDiscoveryInterval
	}
	return time.Duration(m) * time.Minute
}

// SetDiscoveryInterval validates and saves the interval (0 = off).
func (s *Store) SetDiscoveryInterval(d time.Duration) error {
	if d != 0 && (d < MinDiscoveryInterval || d > MaxDiscoveryInterval) {
		return fmt.Errorf("discovery interval must be between %s and 7 days, or off", MinDiscoveryInterval)
	}
	return s.setMany(map[string]string{"discovery.interval_minutes": strconv.Itoa(int(d / time.Minute))})
}

// ── Second factor ──────────────────────────────────────────────────────────

func secretAAD(provider string) string { return "settings:mfa." + provider + ".client_secret" }

// MFA returns the second-factor settings, client secrets decrypted.
func (s *Store) MFA() MFA {
	m := MFA{Provider: ProviderLocal}
	if v, ok := s.get("mfa.provider"); ok && v != "" {
		m.Provider = v
	}
	m.PublicURL, _ = s.get("mfa.public_url")
	m.EmailDomain, _ = s.get("mfa.email_domain")
	for _, p := range []string{ProviderOkta, ProviderGoogle} {
		idp := &m.Okta
		if p == ProviderGoogle {
			idp = &m.Google
		}
		idp.Issuer, _ = s.get("mfa." + p + ".issuer")
		idp.ClientID, _ = s.get("mfa." + p + ".client_id")
		idp.HostedDomain, _ = s.get("mfa." + p + ".hosted_domain")
		if enc, ok := s.get("mfa." + p + ".client_secret"); ok && enc != "" && s.Box != nil {
			if raw, err := hex.DecodeString(enc); err == nil {
				if pt, err := s.Box.Open(raw, secretAAD(p)); err == nil {
					idp.secret = string(pt)
					idp.HasSecret = true
				}
			}
		}
	}
	if p := m.Provider; p == ProviderGoogle {
		m.Google.Issuer = GoogleIssuer
	}
	return m
}

// MFAInput is what the Settings page sends. Empty secrets keep the stored one.
type MFAInput struct {
	Provider    string   `json:"provider"`
	PublicURL   string   `json:"public_url"`
	EmailDomain string   `json:"email_domain"`
	Okta        IdPInput `json:"okta"`
	Google      IdPInput `json:"google"`
}

// IdPInput is one provider's fields from the Settings page.
type IdPInput struct {
	Issuer       string `json:"issuer"`
	ClientID     string `json:"client_id"`
	ClientSecret string `json:"client_secret"`
	HostedDomain string `json:"hosted_domain"`
}

// NormaliseIssuer checks an Okta issuer URL ("https://acme.okta.com" or
// "https://acme.okta.com/oauth2/default").
func NormaliseIssuer(raw string) (string, error) {
	raw = strings.TrimRight(strings.TrimSpace(raw), "/")
	if raw == "" {
		return "", nil
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("Okta issuer must be an https URL, e.g. https://acme.okta.com/oauth2/default")
	}
	return u.String(), nil
}

// NormalisePublicURL checks the externally visible Vanguard URL.
func NormalisePublicURL(raw string) (string, error) {
	raw = strings.TrimRight(strings.TrimSpace(raw), "/")
	if raw == "" {
		return "", nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" {
		return "", errors.New("public URL must look like https://vanguard.example.lan:9443")
	}
	return u.Scheme + "://" + u.Host, nil
}

func cleanDomain(d string) (string, error) {
	d = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(d), "@"))
	if d == "" {
		return "", nil
	}
	if _, err := mail.ParseAddress("x@" + d); err != nil || strings.ContainsAny(d, " /@") || !strings.Contains(d, ".") {
		return "", fmt.Errorf("%q is not a valid email domain", d)
	}
	return d, nil
}

// SetMFA validates and saves second-factor settings. It returns the result.
func (s *Store) SetMFA(in MFAInput) (MFA, error) {
	cur := s.MFA()
	kv := map[string]string{}
	switch in.Provider {
	case ProviderLocal, ProviderOkta, ProviderGoogle:
	default:
		return cur, errors.New("provider must be local, okta or google")
	}
	pub, err := NormalisePublicURL(in.PublicURL)
	if err != nil {
		return cur, err
	}
	dom, err := cleanDomain(in.EmailDomain)
	if err != nil {
		return cur, err
	}
	iss, err := NormaliseIssuer(in.Okta.Issuer)
	if err != nil {
		return cur, err
	}
	hd, err := cleanDomain(in.Google.HostedDomain)
	if err != nil {
		return cur, fmt.Errorf("Google Workspace domain: %w", err)
	}
	kv["mfa.provider"] = in.Provider
	kv["mfa.public_url"] = pub
	kv["mfa.email_domain"] = dom
	kv["mfa.okta.issuer"] = iss
	kv["mfa.okta.client_id"] = strings.TrimSpace(in.Okta.ClientID)
	kv["mfa.google.client_id"] = strings.TrimSpace(in.Google.ClientID)
	kv["mfa.google.hosted_domain"] = hd

	newSecrets := map[string]string{ProviderOkta: in.Okta.ClientSecret, ProviderGoogle: in.Google.ClientSecret}
	has := map[string]bool{ProviderOkta: cur.Okta.HasSecret, ProviderGoogle: cur.Google.HasSecret}
	for p, sec := range newSecrets {
		sec = strings.TrimSpace(sec)
		if sec == "" {
			continue
		}
		sealed, err := s.Box.Seal([]byte(sec), secretAAD(p))
		if err != nil {
			return cur, err
		}
		kv["mfa."+p+".client_secret"] = hex.EncodeToString(sealed)
		has[p] = true
	}

	switch in.Provider {
	case ProviderOkta:
		if iss == "" || kv["mfa.okta.client_id"] == "" || !has[ProviderOkta] {
			return cur, errors.New("Okta needs an issuer URL, client ID and client secret")
		}
	case ProviderGoogle:
		if kv["mfa.google.client_id"] == "" || !has[ProviderGoogle] {
			return cur, errors.New("Google needs an OAuth client ID and client secret")
		}
	}
	if err := s.setMany(kv); err != nil {
		return cur, err
	}
	return s.MFA(), nil
}

// ResetMFA switches back to local TOTP (break-glass, from the CLI).
func (s *Store) ResetMFA() error {
	return s.setMany(map[string]string{"mfa.provider": ProviderLocal})
}

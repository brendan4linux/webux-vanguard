// SPDX-License-Identifier: AGPL-3.0-or-later

package nodes

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"time"
)

// ErrFingerprintMismatch means the node presented a different certificate
// than the one pinned at enrolment: possible interception or a re-keyed node.
var ErrFingerprintMismatch = errors.New("TLS certificate fingerprint does not match the pinned value")

// CertInfo describes a node's TLS certificate as seen at enrolment.
type CertInfo struct {
	Fingerprint string    `json:"fingerprint"` // SHA-256 of DER, lowercase hex
	Subject     string    `json:"subject"`
	Issuer      string    `json:"issuer"`
	NotAfter    time.Time `json:"not_after"`
	SelfSigned  bool      `json:"self_signed"`
	// Hostname is the host name the certificate names (Webux's self-signed
	// certificate uses the server's own hostname), or "" if it names none.
	Hostname string `json:"hostname,omitempty"`
}

// newCertInfo summarises a leaf certificate.
func newCertInfo(leaf *x509.Certificate) *CertInfo {
	return &CertInfo{
		Fingerprint: Fingerprint(leaf),
		Subject:     leaf.Subject.String(),
		Issuer:      leaf.Issuer.String(),
		NotAfter:    leaf.NotAfter,
		SelfSigned:  leaf.Subject.String() == leaf.Issuer.String(),
		Hostname:    certHostname(leaf),
	}
}

// certHostname picks the server's host name from a certificate: the common
// name, else the first DNS name, skipping localhost and IP addresses.
func certHostname(c *x509.Certificate) string {
	for _, h := range append([]string{c.Subject.CommonName}, c.DNSNames...) {
		h = strings.TrimSuffix(strings.TrimSpace(h), ".")
		l := strings.ToLower(h)
		if h == "" || l == "localhost" || strings.HasPrefix(l, "localhost.") || strings.Contains(h, "*") || net.ParseIP(h) != nil {
			continue
		}
		return h
	}
	return ""
}

// Fingerprint returns the lowercase hex SHA-256 of a certificate's DER bytes.
func Fingerprint(c *x509.Certificate) string {
	sum := sha256.Sum256(c.Raw)
	return hex.EncodeToString(sum[:])
}

// NormaliseFingerprint accepts "AA:BB:..." or "aabb..." forms.
func NormaliseFingerprint(fp string) (string, error) {
	fp = strings.ToLower(strings.NewReplacer(":", "", " ", "").Replace(strings.TrimSpace(fp)))
	if len(fp) != 64 {
		return "", errors.New("fingerprint must be a SHA-256 hex digest (64 hex characters)")
	}
	if _, err := hex.DecodeString(fp); err != nil {
		return "", errors.New("fingerprint is not valid hex")
	}
	return fp, nil
}

// NormaliseURL validates a node base URL and reduces it to https://host[:port].
func NormaliseURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return "", errors.New("URL must look like https://host:8989")
	}
	if u.Scheme != "https" {
		return "", errors.New("only https:// node URLs are allowed")
	}
	if u.User != nil {
		return "", errors.New("URL must not contain credentials")
	}
	return "https://" + u.Host, nil
}

// ProbeCertificate connects to a node and reports its leaf certificate without
// trusting it, so an operator can compare the fingerprint out of band before
// pinning it.
func ProbeCertificate(ctx context.Context, baseURL string) (*CertInfo, error) {
	u, err := url.Parse(baseURL)
	if err != nil {
		return nil, err
	}
	host := u.Host
	if u.Port() == "" {
		host = net.JoinHostPort(u.Hostname(), "443")
	}
	d := tls.Dialer{Config: &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}} //nolint:gosec // probe only; result must be confirmed by operator
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	conn, err := d.DialContext(ctx, "tcp", host)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	certs := conn.(*tls.Conn).ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return nil, errors.New("node presented no certificate")
	}
	return newCertInfo(certs[0]), nil
}

// Client talks to one Webux node over a TLS connection pinned to the
// enrolment fingerprint. It authenticates with Webux's X-Webux-Token header
// and keeps the session cookie Webux issues in return, so steady-state polling
// reuses one Webux session instead of minting a new one per request.
type Client struct {
	base  string
	token string
	http  *http.Client
}

// pinnedTLS trusts exactly the certificate whose SHA-256 is fingerprint.
func pinnedTLS(fingerprint string) *tls.Config {
	pinned := fingerprint
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		// Chain verification is replaced by fingerprint pinning below.
		// Webux nodes default to self-signed certs, so CA validation would
		// fail; pinning is strictly stronger for a known fleet.
		InsecureSkipVerify: true, //nolint:gosec // see VerifyConnection
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 || Fingerprint(cs.PeerCertificates[0]) != pinned {
				return ErrFingerprintMismatch
			}
			return nil
		},
	}
}

// NewClient builds a pinned client for a node.
func NewClient(baseURL, fingerprint, token string) *Client {
	tr := &http.Transport{
		Proxy:                 nil, // nodes are on the local network; never route via a proxy
		TLSClientConfig:       pinnedTLS(fingerprint),
		DialContext:           (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 20 * time.Second,
		MaxIdleConnsPerHost:   2,
		IdleConnTimeout:       90 * time.Second,
	}
	jar, _ := cookiejar.New(nil)
	return &Client{
		base:  baseURL,
		token: token,
		http: &http.Client{
			Transport: tr,
			Jar:       jar,
			Timeout:   30 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

func (c *Client) hasSessionCookie() bool {
	u, _ := url.Parse(c.base)
	for _, ck := range c.http.Jar.Cookies(u) {
		if ck.Name == "webux_session" {
			return true
		}
	}
	return false
}

func (c *Client) do(ctx context.Context, method, path string, withToken bool) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "webux-vanguard")
	// Webux service tokens attribute requests to this actor in its audit log;
	// older Webux builds ignore the header.
	req.Header.Set("X-Webux-Actor", "vanguard")
	if withToken {
		req.Header.Set("X-Webux-Token", c.token)
	}
	return c.http.Do(req)
}

// GetJSON fetches path and decodes the JSON body into out.
func (c *Client) GetJSON(ctx context.Context, path string, out any) error {
	useToken := !c.hasSessionCookie()
	resp, err := c.do(ctx, http.MethodGet, path, useToken)
	if err != nil {
		return err
	}
	if resp.StatusCode == http.StatusUnauthorized && !useToken {
		// Cached Webux session expired or was revoked: re-authenticate once.
		resp.Body.Close()
		if resp, err = c.do(ctx, http.MethodGet, path, true); err != nil {
			return err
		}
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode == http.StatusUnauthorized {
		return errors.New("node rejected the API token (401)")
	}
	if resp.StatusCode != http.StatusOK {
		msg := strings.TrimSpace(string(body))
		if len(msg) > 200 {
			msg = msg[:200]
		}
		return fmt.Errorf("GET %s: HTTP %d %s", path, resp.StatusCode, msg)
	}
	return json.Unmarshal(body, out)
}

// ErrHandoffUnsupported means the node's Webux predates sign-in handoff.
var ErrHandoffUnsupported = errors.New("this server's Webux does not support Connect yet: update Webux on it")

// Handoff asks the node for a one-time browser sign-in link for username and
// returns its absolute URL. Always sent with the token (never the cached
// session cookie): Webux only issues links to bypass-token callers.
func (c *Client) Handoff(ctx context.Context, username, next string) (string, error) {
	in := map[string]string{"username": username}
	if next != "" {
		in["next"] = next // older Webux ignores it and lands on the dashboard
	}
	body, _ := json.Marshal(in)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+"/api/auth/handoff", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "webux-vanguard")
	req.Header.Set("X-Webux-Actor", "vanguard")
	req.Header.Set("X-Webux-Token", c.token)
	resp, err := c.http.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	var out struct {
		Path  string `json:"path"`
		Error string `json:"error"`
	}
	_ = json.Unmarshal(raw, &out)
	switch {
	case resp.StatusCode == http.StatusOK && strings.HasPrefix(out.Path, "/auth/handoff?code="):
		return c.base + out.Path, nil
	case resp.StatusCode == http.StatusOK, resp.StatusCode == http.StatusNotFound, resp.StatusCode == http.StatusMethodNotAllowed:
		// Older Webux: unknown /api path (404/405) or the SPA's HTML fallback.
		return "", ErrHandoffUnsupported
	case resp.StatusCode == http.StatusUnauthorized:
		return "", errors.New("node rejected the API token (401)")
	case resp.StatusCode == http.StatusForbidden && out.Error == "":
		return "", errors.New("node refused: Connect needs the server's SSO bypass token as its credential")
	case out.Error != "":
		return "", fmt.Errorf("node refused: %s", out.Error)
	default:
		return "", fmt.Errorf("node returned HTTP %d", resp.StatusCode)
	}
}

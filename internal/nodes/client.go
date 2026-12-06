// SPDX-License-Identifier: AGPL-3.0-or-later

package nodes

import (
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
	leaf := certs[0]
	return &CertInfo{
		Fingerprint: Fingerprint(leaf),
		Subject:     leaf.Subject.String(),
		Issuer:      leaf.Issuer.String(),
		NotAfter:    leaf.NotAfter,
		SelfSigned:  leaf.Subject.String() == leaf.Issuer.String(),
	}, nil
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

// NewClient builds a pinned client for a node.
func NewClient(baseURL, fingerprint, token string) *Client {
	pinned := fingerprint
	tr := &http.Transport{
		Proxy: nil, // nodes are on the local network; never route via a proxy
		TLSClientConfig: &tls.Config{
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
		},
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

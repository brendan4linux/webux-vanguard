// SPDX-License-Identifier: AGPL-3.0-or-later

package nodes

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"
)

// MaxDiscoveryHosts bounds one scan (a /22 of IPv4 addresses).
const MaxDiscoveryHosts = 1024

// Candidate is a server found by discovery or listed in an import file,
// with what Vanguard saw when it connected. No token is ever sent while
// building candidates: only a TLS handshake and an anonymous GET /.
type Candidate struct {
	ImportRow
	Cert     *CertInfo `json:"cert,omitempty"`
	IsWebux  bool      `json:"is_webux"`
	Existing string    `json:"existing,omitempty"` // name of an enrolled node with this URL or name
}

// probeClient connects without trusting the certificate, to read it and the
// login page. Never used with credentials.
func probeClient() *http.Client {
	return &http.Client{
		Timeout: 6 * time.Second,
		Transport: &http.Transport{
			Proxy:               nil,
			TLSClientConfig:     &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS12}, //nolint:gosec // anonymous probe only
			DialContext:         (&net.Dialer{Timeout: 2 * time.Second}).DialContext,
			TLSHandshakeTimeout: 3 * time.Second,
			DisableKeepAlives:   true,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// ProbeWebux reads a server's certificate and checks its landing page looks
// like Webux (the SPA's <title>).
func ProbeWebux(ctx context.Context, c *http.Client, baseURL string) (*CertInfo, bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+"/", nil)
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("User-Agent", "webux-vanguard-discovery")
	resp, err := c.Do(req)
	if err != nil {
		return nil, false, err
	}
	defer resp.Body.Close()
	if resp.TLS == nil || len(resp.TLS.PeerCertificates) == 0 {
		return nil, false, errors.New("no TLS certificate presented")
	}
	info := newCertInfo(resp.TLS.PeerCertificates[0])
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	isWebux := strings.Contains(strings.ToLower(string(body)), "<title>webux</title>")
	return info, isWebux, nil
}

// ExpandTargets turns "10.0.0.0/24", "10.0.0.5" or "10.0.0.10-10.0.0.40"
// (comma/space separated) into IPv4 addresses, capped at MaxDiscoveryHosts.
func ExpandTargets(spec string) ([]netip.Addr, error) {
	var out []netip.Addr
	add := func(a netip.Addr) error {
		if len(out) >= MaxDiscoveryHosts {
			return fmt.Errorf("too many addresses: scan at most %d at a time (a /22)", MaxDiscoveryHosts)
		}
		out = append(out, a)
		return nil
	}
	for _, part := range strings.FieldsFunc(spec, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' }) {
		switch {
		case strings.Contains(part, "/"):
			p, err := netip.ParsePrefix(part)
			if err != nil || !p.Addr().Is4() {
				return nil, fmt.Errorf("invalid IPv4 range %q", part)
			}
			p = p.Masked()
			if p.Bits() < 32-10 {
				return nil, fmt.Errorf("%s is too large: use /22 or smaller", part)
			}
			first, last := p.Addr(), lastAddr(p)
			for a := first; p.Contains(a); a = a.Next() {
				if p.Bits() <= 30 && (a == first || a == last) {
					continue // network and broadcast
				}
				if err := add(a); err != nil {
					return nil, err
				}
			}
		case strings.Contains(part, "-"):
			lo, hi, _ := strings.Cut(part, "-")
			a, err1 := netip.ParseAddr(lo)
			b, err2 := netip.ParseAddr(hi)
			if err1 != nil || err2 != nil || !a.Is4() || !b.Is4() || b.Less(a) {
				return nil, fmt.Errorf("invalid address range %q", part)
			}
			for x := a; !b.Less(x); x = x.Next() {
				if err := add(x); err != nil {
					return nil, err
				}
			}
		default:
			a, err := netip.ParseAddr(part)
			if err != nil || !a.Is4() {
				return nil, fmt.Errorf("invalid IPv4 address %q", part)
			}
			if err := add(a); err != nil {
				return nil, err
			}
		}
	}
	if len(out) == 0 {
		return nil, errors.New("enter an address range, e.g. 10.0.0.0/24")
	}
	return out, nil
}

func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Addr().As4()
	host := uint32(1)<<(32-p.Bits()) - 1
	v := (uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])) | host
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}

// Discover scans addresses × ports for listening HTTPS servers and reports
// which look like Webux. Hosts with nothing listening are omitted.
func Discover(ctx context.Context, addrs []netip.Addr, ports []int) []Candidate {
	type job struct {
		addr netip.Addr
		port int
	}
	jobs := make(chan job)
	var mu sync.Mutex
	var out []Candidate
	var wg sync.WaitGroup
	client := probeClient()
	dialer := &net.Dialer{Timeout: 1200 * time.Millisecond}

	for w := 0; w < 128; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				hostport := net.JoinHostPort(j.addr.String(), fmt.Sprint(j.port))
				conn, err := dialer.DialContext(ctx, "tcp", hostport)
				if err != nil {
					continue
				}
				conn.Close()
				c := Candidate{ImportRow: ImportRow{URL: "https://" + hostport, Tags: []string{}}}
				pctx, cancel := context.WithTimeout(ctx, 6*time.Second)
				c.Cert, c.IsWebux, err = ProbeWebux(pctx, client, c.URL)
				cancel()
				if err != nil {
					c.Error = shortErr(err)
				}
				// Name it after the server's own hostname: Webux puts it in its
				// self-signed certificate. Fall back to reverse DNS, then the IP.
				if c.Cert != nil && c.Cert.Hostname != "" {
					c.Name = SuggestName(c.Cert.Hostname)
				} else {
					c.Name = SuggestName(reverseName(ctx, j.addr))
				}
				mu.Lock()
				out = append(out, c)
				mu.Unlock()
			}
		}()
	}
feed:
	for _, a := range addrs {
		for _, p := range ports {
			select {
			case jobs <- job{a, p}:
			case <-ctx.Done():
				break feed
			}
		}
	}
	close(jobs)
	wg.Wait()
	uniqueNames(out)
	return out
}

// uniqueNames keeps suggested names distinct (several ports on one host, or
// hosts sharing a reverse-DNS name), since node names must be unique.
func uniqueNames(cs []Candidate) {
	sort.Slice(cs, func(i, j int) bool { return cs[i].URL < cs[j].URL })
	seen := map[string]int{}
	for _, c := range cs {
		seen[strings.ToLower(c.Name)]++
	}
	used := map[string]bool{}
	for i := range cs {
		n := cs[i].Name
		if seen[strings.ToLower(n)] > 1 {
			if _, port, err := net.SplitHostPort(strings.TrimPrefix(cs[i].URL, "https://")); err == nil {
				n += "-" + port
			}
		}
		base := n
		for k := 2; used[strings.ToLower(n)]; k++ {
			n = fmt.Sprintf("%s-%d", base, k)
		}
		used[strings.ToLower(n)] = true
		cs[i].Name = n
	}
}

func reverseName(ctx context.Context, a netip.Addr) string {
	ctx, cancel := context.WithTimeout(ctx, 700*time.Millisecond)
	defer cancel()
	if names, err := net.DefaultResolver.LookupAddr(ctx, a.String()); err == nil && len(names) > 0 {
		return names[0]
	}
	return a.String()
}

// ProbeRows fills in certificate details for import rows (anonymously) and
// flags rows whose supplied fingerprint doesn't match what the server shows.
func ProbeRows(ctx context.Context, rows []ImportRow) []Candidate {
	out := make([]Candidate, len(rows))
	client := probeClient()
	sem := make(chan struct{}, 32)
	var wg sync.WaitGroup
	for i, r := range rows {
		out[i] = Candidate{ImportRow: r}
		if r.Error != "" {
			continue
		}
		wg.Add(1)
		go func(c *Candidate) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			pctx, cancel := context.WithTimeout(ctx, 8*time.Second)
			defer cancel()
			cert, isWebux, err := ProbeWebux(pctx, client, c.URL)
			if err != nil {
				c.Error = "unreachable: " + shortErr(err)
				return
			}
			c.Cert, c.IsWebux = cert, isWebux
			// A row without a name column was named after its IP address;
			// prefer the hostname the server's certificate gives.
			if cert.Hostname != "" && c.Name == ipName(c.URL) {
				c.Name = SuggestName(cert.Hostname)
			}
			if c.Fingerprint != "" && c.Fingerprint != cert.Fingerprint {
				c.Error = "certificate fingerprint does not match the one in the file"
			}
		}(&out[i])
	}
	wg.Wait()
	return out
}

// ipName is the name SuggestName gives a URL whose host is an IP address, or "".
func ipName(u string) string {
	host := strings.TrimPrefix(u, "https://")
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if net.ParseIP(host) == nil {
		return ""
	}
	return SuggestName(host)
}

// shortErr drops the "Get \"https://…\": dial tcp …:" prefix and keeps the cause.
func shortErr(err error) string {
	s := err.Error()
	if i := strings.LastIndex(s, ": "); i > 0 {
		s = s[i+2:]
	}
	return s
}

// MarkExisting flags candidates whose URL or name is already enrolled.
func (s *Store) MarkExisting(cs []Candidate) error {
	list, err := s.List()
	if err != nil {
		return err
	}
	byURL, byName := map[string]string{}, map[string]string{}
	for _, n := range list {
		byURL[n.URL] = n.Name
		byName[strings.ToLower(n.Name)] = n.Name
	}
	for i := range cs {
		if n, ok := byURL[cs[i].URL]; ok {
			cs[i].Existing = n
		} else if n, ok := byName[strings.ToLower(cs[i].Name)]; ok {
			cs[i].Existing = n
		}
	}
	return nil
}

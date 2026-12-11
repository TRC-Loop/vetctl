// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package surface

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/TRC-Loop/vetctl/internal/finding"
	"github.com/TRC-Loop/vetctl/internal/scan"
)

// webProcesses are probed for TLS on every port they listen on.
var webProcesses = []string{"nginx", "apache2", "httpd", "haproxy", "caddy", "traefik", "envoy", "lighttpd", "docker-proxy", "openresty"}

const probeTimeout = 3 * time.Second

type probeResult struct {
	port    int
	addr    string
	public  bool
	process string
	cert    *x509.Certificate
	version uint16
	old     []string // accepted legacy protocols
	weak    string   // negotiated insecure cipher
}

// dialTLS connects to addr with cfg and returns the connection state.
var dialTLS = func(ctx context.Context, addr string, cfg *tls.Config) (*tls.ConnectionState, error) {
	d := tls.Dialer{NetDialer: &net.Dialer{Timeout: probeTimeout}, Config: cfg}
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	st := conn.(*tls.Conn).ConnectionState()
	return &st, nil
}

func probeAddr(l listener) string {
	for _, a := range l.Addrs {
		if a.IsUnspecified() {
			if a.To4() != nil {
				return net.JoinHostPort("127.0.0.1", strconv.Itoa(l.Port))
			}
			return net.JoinHostPort("::1", strconv.Itoa(l.Port))
		}
	}
	return net.JoinHostPort(l.Addrs[0].String(), strconv.Itoa(l.Port))
}

// probe performs the handshakes for one listener.
func probe(ctx context.Context, l listener) *probeResult {
	addr := probeAddr(l)
	base := &tls.Config{InsecureSkipVerify: true} //nolint:gosec // we only read the certificate
	st, err := dialTLS(ctx, addr, base)
	if err != nil || len(st.PeerCertificates) == 0 {
		return nil
	}
	res := &probeResult{port: l.Port, addr: addr, public: l.Public, process: l.Process, cert: st.PeerCertificates[0], version: st.Version}
	for _, v := range []struct {
		ver  uint16
		name string
	}{{tls.VersionTLS10, "TLS 1.0"}, {tls.VersionTLS11, "TLS 1.1"}} {
		cfg := &tls.Config{InsecureSkipVerify: true, MinVersion: v.ver, MaxVersion: v.ver} //nolint:gosec
		if _, err := dialTLS(ctx, addr, cfg); err == nil {
			res.old = append(res.old, v.name)
		}
	}
	var weak []uint16
	for _, cs := range tls.InsecureCipherSuites() {
		if slices.Contains(cs.SupportedVersions, tls.VersionTLS12) {
			weak = append(weak, cs.ID)
		}
	}
	cfg := &tls.Config{InsecureSkipVerify: true, MaxVersion: tls.VersionTLS12, CipherSuites: weak} //nolint:gosec
	if st, err := dialTLS(ctx, addr, cfg); err == nil {
		res.weak = tls.CipherSuiteName(st.CipherSuite)
	}
	return res
}

func checkTLS(ctx context.Context, env *scan.Env, r *scan.Reporter, listen []listener) {
	cfg := env.Config.Surface
	if !cfg.TLSProbe {
		return
	}
	var targets []listener
	for _, l := range listen {
		if l.Proto != "tcp" || len(l.Addrs) == 0 || !wanted(env, l, nil) {
			continue
		}
		if slices.Contains(cfg.TLSPorts, l.Port) || slices.Contains(webProcesses, l.Process) {
			targets = append(targets, l)
		}
	}
	if len(targets) == 0 {
		return
	}
	results := make([]*probeResult, len(targets))
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for i, l := range targets {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			results[i] = probe(ctx, l)
		}()
	}
	wg.Wait()
	now := env.Now()
	for _, res := range results {
		if res == nil {
			continue
		}
		r.Debug("TLS on port %d: %s, certificate for %s", res.port, tls.VersionName(res.version), certName(res.cert))
		reportCert(r, res.cert, now, cfg.CertWarnDays, fmt.Sprintf("port/%d", res.port), fmt.Sprintf("port %d", res.port), true)
		if res.public && isSelfSigned(res.cert) {
			r.AddTotal(1)
			r.Find(finding.Finding{
				Check:    "tls.self_signed",
				Subject:  fmt.Sprintf("port/%d", res.port),
				Severity: finding.Low,
				Title:    fmt.Sprintf("TLS: self-signed certificate on public port %d", res.port),
				Detail:   fmt.Sprintf("The certificate on port %d (%s) is self-signed. Clients cannot verify it, which trains users to click through warnings.", res.port, certName(res.cert)),
				Fix:      &finding.Fix{Note: "Use a certificate from a public CA, for example Let's Encrypt via certbot.", Commands: []string{"certbot --nginx", "certbot --apache"}},
			})
		}
		r.AddTotal(2)
		if len(res.old) > 0 {
			r.Find(finding.Finding{
				Check:    "tls.old_protocol",
				Subject:  fmt.Sprintf("port/%d", res.port),
				Severity: finding.Medium,
				Title:    fmt.Sprintf("TLS: port %d accepts %s", res.port, strings.Join(res.old, " and ")),
				Detail:   fmt.Sprintf("%s on port %d accepts %s. These protocol versions are deprecated (RFC 8996) and have known weaknesses.", orUnknown(res.process), res.port, strings.Join(res.old, " and ")),
				Fix: &finding.Fix{
					Note: "Allow only TLS 1.2 and 1.3.",
					Diff: "# nginx\n-ssl_protocols TLSv1 TLSv1.1 TLSv1.2 TLSv1.3;\n+ssl_protocols TLSv1.2 TLSv1.3;\n# Apache\n-SSLProtocol all\n+SSLProtocol -all +TLSv1.2 +TLSv1.3",
				},
				References: []string{"https://datatracker.ietf.org/doc/html/rfc8996", "https://ssl-config.mozilla.org/"},
			})
		} else {
			r.Pass("tls.old_protocol", fmt.Sprintf("TLS on port %d rejects TLS 1.0 and 1.1", res.port))
		}
		if res.weak != "" {
			r.Find(finding.Finding{
				Check:      "tls.weak_cipher",
				Subject:    fmt.Sprintf("port/%d", res.port),
				Severity:   finding.Medium,
				Title:      fmt.Sprintf("TLS: port %d accepts weak cipher %s", res.port, res.weak),
				Detail:     fmt.Sprintf("Port %d negotiated %s when offered only insecure cipher suites (3DES, RC4 or CBC with SHA-1 and RSA key exchange).", res.port, res.weak),
				Fix:        &finding.Fix{Note: "Use the Mozilla \"intermediate\" cipher list.", Commands: []string{"open https://ssl-config.mozilla.org/"}},
				References: []string{"https://ssl-config.mozilla.org/"},
			})
		} else {
			r.Pass("tls.weak_cipher", fmt.Sprintf("TLS on port %d rejects insecure cipher suites", res.port))
		}
	}
}

func orUnknown(s string) string {
	if s == "" {
		return "the service"
	}
	return s
}

func certName(c *x509.Certificate) string {
	if len(c.DNSNames) > 0 {
		return strings.Join(c.DNSNames[:min(3, len(c.DNSNames))], ", ")
	}
	return c.Subject.CommonName
}

func isSelfSigned(c *x509.Certificate) bool {
	if c.Subject.String() != c.Issuer.String() {
		return false
	}
	return c.CheckSignatureFrom(c) == nil
}

// reportCert reports the expiry of one certificate.
func reportCert(r *scan.Reporter, c *x509.Certificate, now time.Time, warnDays int, subject, where string, live bool) {
	r.AddTotal(1)
	name := certName(c)
	left := c.NotAfter.Sub(now)
	days := int(left.Hours() / 24)
	fix := &finding.Fix{
		Note:     "Renew the certificate and reload the service. For Let's Encrypt, check why automatic renewal failed.",
		Commands: []string{"certbot renew", "systemctl list-timers 'certbot*'", "journalctl -u certbot --since -7d"},
	}
	ev := map[string]any{"subject": name, "issuer": c.Issuer.CommonName, "not_after": c.NotAfter.Format(time.RFC3339)}
	switch {
	case left <= 0:
		sev := finding.Critical
		if !live {
			sev = finding.High
		}
		r.Find(finding.Finding{
			Check: "tls.cert_expiry", Subject: subject, Severity: sev,
			Title:    fmt.Sprintf("TLS: certificate for %s on %s expired %s", name, where, c.NotAfter.Format("2006-01-02")),
			Detail:   fmt.Sprintf("The certificate for %s (%s) expired on %s. Clients will refuse to connect.", name, where, c.NotAfter.Format("2006-01-02")),
			Fix:      fix,
			Evidence: ev,
		})
	case days < warnDays:
		sev := finding.Medium
		if days < 7 {
			sev = finding.High
		}
		r.Find(finding.Finding{
			Check: "tls.cert_expiry", Subject: subject, Severity: sev,
			Title:    fmt.Sprintf("TLS: certificate for %s on %s expires in %d days", name, where, days),
			Detail:   fmt.Sprintf("The certificate for %s (%s) expires on %s. Let's Encrypt renews 30 days before expiry, so a certificate this close to expiry usually means renewal is failing.", name, where, c.NotAfter.Format("2006-01-02")),
			Fix:      fix,
			Evidence: ev,
		})
	default:
		r.Pass("tls.cert_expiry", fmt.Sprintf("TLS certificate for %s on %s valid for %d days", name, where, days))
	}
}

// checkCertFiles checks certificate files below surface.cert_paths.
func checkCertFiles(env *scan.Env, r *scan.Reporter) {
	if len(env.Opts.Targets) > 0 && !env.Opts.Wants("nginx", "apache", "npm", "haproxy", "certbot") {
		return
	}
	seen := map[string]bool{}
	now := env.Now()
	for _, root := range env.Config.Surface.CertPaths {
		real := env.FS.Path(root)
		base := strings.Count(filepath.Clean(real), string(os.PathSeparator))
		_ = filepath.WalkDir(real, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return nil
			}
			if d.IsDir() {
				if strings.Count(p, string(os.PathSeparator))-base >= 5 {
					return fs.SkipDir
				}
				return nil
			}
			name := d.Name()
			if !isCertFileName(name) {
				return nil
			}
			info, err := os.Stat(p) // follow letsencrypt live/ symlinks
			if err != nil || !info.Mode().IsRegular() || info.Size() > 1<<20 {
				return nil
			}
			data, err := os.ReadFile(p)
			if err != nil {
				return nil
			}
			c := leafCert(data)
			if c == nil || c.IsCA {
				return nil
			}
			key := c.Issuer.String() + "/" + c.SerialNumber.String()
			if seen[key] {
				return nil
			}
			seen[key] = true
			host := env.FS.Rel(p)
			reportCert(r, c, now, env.Config.Surface.CertWarnDays, host, host, false)
			return nil
		})
	}
}

func isCertFileName(name string) bool {
	if strings.Contains(name, "key") || strings.Contains(name, "chain.pem") && !strings.HasPrefix(name, "fullchain") {
		return false
	}
	for _, ext := range []string{".pem", ".crt", ".cer"} {
		if strings.HasSuffix(name, ext) {
			return true
		}
	}
	return false
}

func leafCert(data []byte) *x509.Certificate {
	for {
		var b *pem.Block
		b, data = pem.Decode(data)
		if b == nil {
			return nil
		}
		if b.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil
		}
		return c
	}
}

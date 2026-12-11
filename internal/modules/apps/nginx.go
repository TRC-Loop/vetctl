// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package apps

import (
	"fmt"
	"net"
	"path"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/TRC-Loop/vetctl/internal/docker"
	"github.com/TRC-Loop/vetctl/internal/feeds"
	"github.com/TRC-Loop/vetctl/internal/finding"
)

const nginxDocs = "https://nginx.org/en/docs/"

// nginxInstance is one nginx (host or container) with its parsed config.
type nginxInstance struct {
	Label    string // "host" or "container/<name>"
	Version  string // e.g. "1.24.0", "" when unknown
	Config   *NginxConfig
	ReadFile func(path string) ([]byte, error) // reads certificates
	// NPM marks Nginx Proxy Manager: its proxy hosts are checked by the
	// NPM checks, so the per server header checks skip them here.
	NPM bool
}

type nginxOpts struct {
	RequireHeaders []string
	IgnoreServers  []string
	CertWarnDays   int
	Now            time.Time
}

// server is a server block with values resolved against http.
type nginxServer struct {
	D       *Directive
	Names   []string
	Listens []*Directive
	TLS     bool
	Label   string
}

func newServer(d *Directive) nginxServer {
	s := nginxServer{D: d}
	for _, sn := range find(d.Block, "server_name") {
		s.Names = append(s.Names, sn.Args...)
	}
	s.Listens = find(d.Block, "listen")
	for _, l := range s.Listens {
		if slices.Contains(l.Args, "ssl") || slices.Contains(l.Args, "quic") {
			s.TLS = true
		}
	}
	if ssl := first(d.Block, "ssl"); ssl != nil && ssl.Arg(0) == "on" {
		s.TLS = true
	}
	name := "_"
	if len(s.Names) > 0 && s.Names[0] != "" {
		name = s.Names[0]
	}
	port := "80"
	if len(s.Listens) > 0 {
		port = listenPort(s.Listens[0].Arg(0))
	}
	s.Label = name + ":" + port
	return s
}

// listenPort extracts the port from a listen address ("443", "[::]:443",
// "127.0.0.1:8080", "127.0.0.1" means 80). Unix sockets return "unix".
func listenPort(addr string) string {
	if strings.HasPrefix(addr, "unix:") {
		return "unix"
	}
	if _, err := strconv.Atoi(addr); err == nil {
		return addr
	}
	if i := strings.LastIndex(addr, ":"); i >= 0 && !strings.HasSuffix(addr, "]") {
		return addr[i+1:]
	}
	return "80"
}

// listenLocal reports whether a listen address only binds loopback.
func listenLocal(addr string) bool {
	host := addr
	if i := strings.LastIndex(addr, ":"); i >= 0 && !strings.HasSuffix(addr, "]") {
		host = addr[:i]
	}
	host = strings.Trim(host, "[]")
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// effective returns the args of the first directive named name in the
// server block, else in http, else nil.
func effective(srv, http *Directive, name string) []string {
	if d := first(srv.Block, name); d != nil {
		return d.Args
	}
	if http != nil {
		if d := first(http.Block, name); d != nil {
			return d.Args
		}
	}
	return nil
}

// headerNames returns lower-cased add_header names set directly in block.
func headerNames(block []*Directive) []string {
	var out []string
	for _, d := range find(block, "add_header") {
		out = append(out, strings.ToLower(d.Arg(0)))
	}
	return out
}

// serverHeaders returns header names effective for a server: its own
// add_header set (or http's when it has none) plus any set in locations.
func serverHeaders(srv, http *Directive) []string {
	hs := headerNames(srv.Block)
	if len(hs) == 0 && http != nil {
		hs = headerNames(http.Block)
	}
	walk(srv.Block, func(d *Directive, _ []*Directive) {
		if d.Name == "location" || d.Name == "if" {
			hs = append(hs, headerNames(d.Block)...)
		}
	})
	return hs
}

func versionAtLeast(v string, want ...int) bool {
	parts := strings.Split(v, ".")
	for i, w := range want {
		if i >= len(parts) {
			return false
		}
		n, err := strconv.Atoi(parts[i])
		if err != nil {
			return false
		}
		if n != w {
			return n > w
		}
	}
	return true
}

func (o nginxOpts) ignored(s nginxServer) bool {
	for _, n := range s.Names {
		if slices.Contains(o.IgnoreServers, n) {
			return true
		}
	}
	return false
}

var privateNets = func() []*net.IPNet {
	var out []*net.IPNet
	for _, c := range []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7", "fe80::/10"} {
		_, n, _ := net.ParseCIDR(c)
		out = append(out, n)
	}
	return out
}()

// remoteUpstream reports whether a proxy_pass target is plain HTTP to a
// host outside this machine and private networks.
func remoteUpstream(target string) (string, bool) {
	rest, ok := strings.CutPrefix(target, "http://")
	if !ok || strings.Contains(rest, "$") {
		return "", false
	}
	host := rest
	if i := strings.IndexAny(host, "/?"); i >= 0 {
		host = host[:i]
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() {
			return "", false
		}
		for _, n := range privateNets {
			if n.Contains(ip) {
				return "", false
			}
		}
		return host, true
	}
	if !strings.Contains(host, ".") || host == "localhost" {
		return "", false // upstream block or container name
	}
	for _, suf := range []string{".local", ".lan", ".internal", ".home", ".localdomain", ".svc", ".cluster.local"} {
		if strings.HasSuffix(host, suf) {
			return "", false
		}
	}
	return host, true
}

// analyzeNginx checks one nginx instance.
func analyzeNginx(in nginxInstance, o nginxOpts) results {
	var rs results
	cfg := in.Config
	http := cfg.HTTP()
	subj := func(check string) string { return "nginx:" + in.Label + ":" + check }
	who := "nginx"
	if in.Label != "host" {
		who = "nginx (" + strings.TrimPrefix(in.Label, "container/") + ")"
	}

	var servers []nginxServer
	for _, d := range cfg.Servers() {
		s := newServer(d)
		if !o.ignored(s) {
			servers = append(servers, s)
		}
	}
	npmHost := func(s nginxServer) bool {
		return in.NPM && strings.HasPrefix(s.D.File, "/data/nginx/")
	}

	// server_tokens: default on.
	var leaking []string
	httpTokens := "on"
	if http != nil {
		if d := first(http.Block, "server_tokens"); d != nil {
			httpTokens = d.Arg(0)
		}
	}
	for _, s := range servers {
		v := httpTokens
		if d := first(s.D.Block, "server_tokens"); d != nil {
			v = d.Arg(0)
		}
		if v != "off" {
			leaking = append(leaking, s.Label)
		}
	}
	if len(servers) == 0 && httpTokens != "off" && http != nil {
		leaking = append(leaking, "http")
	}
	if len(leaking) > 0 {
		rs.find(finding.Finding{
			Check: "nginx.server_tokens", Subject: subj("server_tokens"), Severity: finding.Medium,
			Title:  who + ": server_tokens on (version disclosed)",
			Detail: "nginx sends its version in the Server header and on error pages, which helps attackers pick exploits. Affected: " + truncList(leaking, 8),
			Fix: &finding.Fix{
				Note:     "In the http block of " + cfg.Main + ":",
				Diff:     "  http {\n+     server_tokens off;",
				Commands: []string{"nginx -t && systemctl reload nginx"},
			},
			References: []string{nginxDocs + "http/ngx_http_core_module.html#server_tokens"},
		})
	} else {
		rs.pass("nginx.server_tokens", who+": server_tokens off")
	}

	// TLS settings per server.
	var weakProto, unsetProto, weakCipher, noHSTS []string
	missingHeaders := map[string][]string{}
	certs := map[string]*Directive{}
	for _, s := range servers {
		if !s.TLS {
			continue
		}
		protos := effective(s.D, http, "ssl_protocols")
		if protos == nil {
			if !versionAtLeast(in.Version, 1, 23, 4) {
				unsetProto = append(unsetProto, s.Label)
			}
		} else if w := weakProtocols(protos); len(w) > 0 {
			weakProto = append(weakProto, s.Label+" ("+strings.Join(w, " ")+")")
		}
		if c := effective(s.D, http, "ssl_ciphers"); c != nil {
			if w := weakCiphers(strings.Join(c, " ")); len(w) > 0 {
				weakCipher = append(weakCipher, s.Label+" ("+truncList(w, 4)+")")
			}
		}
		if cert := effective(s.D, http, "ssl_certificate"); len(cert) > 0 && !strings.Contains(cert[0], "$") {
			if _, ok := certs[cert[0]]; !ok {
				certs[cert[0]] = s.D
			}
		}
		if npmHost(s) {
			continue
		}
		hs := serverHeaders(s.D, http)
		if !slices.Contains(hs, "strict-transport-security") {
			noHSTS = append(noHSTS, s.Label)
		}
		for _, h := range o.RequireHeaders {
			if strings.EqualFold(h, "Strict-Transport-Security") {
				continue
			}
			if !slices.Contains(hs, strings.ToLower(h)) {
				missingHeaders[s.Label] = append(missingHeaders[s.Label], h)
			}
		}
	}
	tlsDiff := "  server {\n      listen 443 ssl;\n+     ssl_protocols TLSv1.2 TLSv1.3;"
	if len(weakProto) > 0 {
		rs.find(finding.Finding{
			Check: "nginx.ssl_protocols", Subject: subj("ssl_protocols"), Severity: finding.High,
			Title:      who + ": legacy TLS protocols enabled",
			Detail:     "TLS 1.0, TLS 1.1 and SSL are deprecated (RFC 8996) and have known weaknesses. Affected: " + truncList(weakProto, 6),
			Fix:        &finding.Fix{Diff: "- ssl_protocols TLSv1 TLSv1.1 TLSv1.2;\n+ ssl_protocols TLSv1.2 TLSv1.3;", Commands: []string{"nginx -t && systemctl reload nginx"}},
			References: []string{"https://ssl-config.mozilla.org/#server=nginx", "https://www.rfc-editor.org/rfc/rfc8996"},
		})
	} else if len(unsetProto) > 0 {
		rs.find(finding.Finding{
			Check: "nginx.ssl_protocols", Subject: subj("ssl_protocols"), Severity: finding.Medium,
			Title: who + ": ssl_protocols not set",
			Detail: "nginx before 1.23.4 enables TLS 1.0 and 1.1 by default (version here: " + orUnknown(in.Version) +
				"). Set ssl_protocols explicitly. Affected: " + truncList(unsetProto, 6),
			Fix:        &finding.Fix{Diff: tlsDiff, Commands: []string{"nginx -t && systemctl reload nginx"}},
			References: []string{"https://ssl-config.mozilla.org/#server=nginx"},
		})
	} else if hasTLS(servers) {
		rs.pass("nginx.ssl_protocols", who+": only modern TLS protocols")
	}
	if len(weakCipher) > 0 {
		rs.find(finding.Finding{
			Check: "nginx.ssl_ciphers", Subject: subj("ssl_ciphers"), Severity: finding.High,
			Title:  who + ": weak TLS ciphers enabled",
			Detail: "The cipher list allows broken algorithms (RC4, DES, 3DES, MD5, NULL or EXPORT). Affected: " + truncList(weakCipher, 6),
			Fix: &finding.Fix{Note: "Use the Mozilla intermediate configuration:",
				Diff:     "+ ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305;\n+ ssl_prefer_server_ciphers off;",
				Commands: []string{"nginx -t && systemctl reload nginx"}},
			References: []string{"https://ssl-config.mozilla.org/#server=nginx"},
		})
	} else if hasTLS(servers) {
		rs.pass("nginx.ssl_ciphers", who+": no weak TLS ciphers")
	}
	if len(noHSTS) > 0 {
		rs.find(finding.Finding{
			Check: "nginx.hsts", Subject: subj("hsts"), Severity: finding.Medium,
			Title:  fmt.Sprintf("%s: %d TLS %s without HSTS", who, len(noHSTS), plural(len(noHSTS), "server", "servers")),
			Detail: "Without Strict-Transport-Security, browsers can be downgraded to plain HTTP on first contact. Affected: " + truncList(noHSTS, 8),
			Fix: &finding.Fix{Diff: "  server {\n      listen 443 ssl;\n+     add_header Strict-Transport-Security \"max-age=63072000\" always;",
				Note:     "add_header in a location replaces all headers inherited from the server block; repeat it there if a location sets its own headers.",
				Commands: []string{"nginx -t && systemctl reload nginx"}},
			References: []string{nginxDocs + "http/ngx_http_headers_module.html#add_header"},
		})
	} else if hasTLS(servers) {
		rs.pass("nginx.hsts", who+": HSTS set on TLS servers")
	}
	if len(missingHeaders) > 0 {
		labels := make([]string, 0, len(missingHeaders))
		for l := range missingHeaders {
			labels = append(labels, l)
		}
		sort.Strings(labels)
		var parts []string
		for _, l := range labels {
			parts = append(parts, l+": "+strings.Join(missingHeaders[l], ", "))
		}
		var diff strings.Builder
		for _, h := range o.RequireHeaders {
			if !strings.EqualFold(h, "Strict-Transport-Security") {
				fmt.Fprintf(&diff, "+     add_header %s %q always;\n", h, defaultHeaderValue(h))
			}
		}
		rs.find(finding.Finding{
			Check: "nginx.security_headers", Subject: subj("security_headers"), Severity: finding.Low,
			Title:  who + ": security headers missing on TLS servers",
			Detail: "Required by apps.nginx.require_headers. Missing: " + truncList(parts, 6),
			Fix:    &finding.Fix{Diff: strings.TrimRight(diff.String(), "\n"), Commands: []string{"nginx -t && systemctl reload nginx"}},
		})
	}

	// autoindex and stub_status.
	var autoindex, status []string
	walk(cfg.Root, func(d *Directive, parents []*Directive) {
		switch d.Name {
		case "autoindex":
			if d.Arg(0) == "on" {
				autoindex = append(autoindex, d.Where())
			}
		case "stub_status":
			if !accessRestricted(parents) {
				status = append(status, d.Where())
			}
		}
	})
	if len(autoindex) > 0 {
		rs.find(finding.Finding{
			Check: "nginx.autoindex", Subject: subj("autoindex"), Severity: finding.Medium,
			Title:  who + ": directory listing enabled (autoindex on)",
			Detail: "Directory listings expose file names such as backups and config files. At: " + truncList(autoindex, 6),
			Fix:    &finding.Fix{Diff: "- autoindex on;\n+ autoindex off;", Commands: []string{"nginx -t && systemctl reload nginx"}},
		})
	} else {
		rs.pass("nginx.autoindex", who+": no directory listings")
	}
	if len(status) > 0 {
		rs.find(finding.Finding{
			Check: "nginx.stub_status", Subject: subj("stub_status"), Severity: finding.Medium,
			Title:  who + ": stub_status reachable without access control",
			Detail: "The status page reveals connection counts and is often used for reconnaissance. At: " + truncList(status, 6),
			Fix:    &finding.Fix{Diff: "  location = /nginx_status {\n      stub_status;\n+     allow 127.0.0.1;\n+     deny all;\n  }"},
		})
	}

	// Default server per port.
	ports := map[string]bool{}
	defaults := map[string]bool{}
	for _, s := range servers {
		for _, l := range s.Listens {
			p := listenPort(l.Arg(0))
			if p == "unix" {
				continue
			}
			ports[p] = true
			if slices.Contains(l.Args, "default_server") || slices.Contains(l.Args, "default") {
				defaults[p] = true
			}
		}
		if slices.Contains(s.Names, "_") {
			for _, l := range s.Listens {
				defaults[listenPort(l.Arg(0))] = true
			}
		}
	}
	var noDefault []string
	for p := range ports {
		if (p == "80" || p == "443") && !defaults[p] {
			noDefault = append(noDefault, p)
		}
	}
	sort.Strings(noDefault)
	if len(noDefault) > 0 && len(servers) > 1 {
		rs.find(finding.Finding{
			Check: "nginx.default_server", Subject: subj("default_server"), Severity: finding.Low,
			Title:  who + ": no catch-all default server on port " + strings.Join(noDefault, ", "),
			Detail: "Requests with an unknown Host header (scanners, IP address access) are answered by the first server block, which exposes that site to anyone.",
			Fix:    &finding.Fix{Diff: "+ server {\n+     listen 80 default_server;\n+     listen 443 ssl default_server;\n+     ssl_reject_handshake on;\n+     return 444;\n+ }"},
		})
	}

	// Certificates.
	paths := make([]string, 0, len(certs))
	for p := range certs {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		if in.ReadFile == nil {
			break
		}
		if in.NPM && strings.HasPrefix(p, "/etc/letsencrypt/live/npm-") {
			continue // checked by the NPM checks with renewal context
		}
		data, err := in.ReadFile(p)
		if err != nil {
			continue
		}
		cert, err := leafCert(data)
		if err != nil {
			continue
		}
		sev, msg := certExpiry(cert.NotAfter, o.Now, o.CertWarnDays)
		if sev == finding.None {
			rs.pass("nginx.certificate", who+": certificate "+p+" "+msg)
			continue
		}
		rs.find(finding.Finding{
			Check: "nginx.certificate", Subject: subj("cert:" + p), Severity: sev,
			Title:  fmt.Sprintf("%s: certificate %s %s", who, path.Base(path.Dir(p))+"/"+path.Base(p), msg),
			Detail: fmt.Sprintf("Certificate %s for %s %s.", p, strings.Join(cert.DNSNames, ", "), msg),
			Fix: &finding.Fix{Note: "Renew the certificate and reload nginx. For Let's Encrypt:",
				Commands: []string{"certbot renew", "nginx -t && systemctl reload nginx"}},
			Evidence: map[string]any{"not_after": cert.NotAfter.Format(time.RFC3339), "issuer": cert.Issuer.CommonName},
		})
	}

	// Plain HTTP to remote upstreams.
	var remote []string
	walk(cfg.Root, func(d *Directive, _ []*Directive) {
		if d.Name == "proxy_pass" {
			if h, ok := remoteUpstream(d.Arg(0)); ok {
				remote = append(remote, h+" ("+d.Where()+")")
			}
		}
	})
	if len(remote) > 0 {
		rs.find(finding.Finding{
			Check: "nginx.plain_upstream", Subject: subj("plain_upstream"), Severity: finding.Low,
			Title:  who + ": proxies to remote hosts over plain HTTP",
			Detail: "Traffic between nginx and these upstreams is unencrypted: " + truncList(remote, 6),
			Fix:    &finding.Fix{Diff: "- proxy_pass http://backend.example.com;\n+ proxy_pass https://backend.example.com;\n+ proxy_ssl_verify on;"},
		})
	}
	return rs
}

func orUnknown(v string) string {
	if v == "" {
		return "unknown"
	}
	return v
}

func hasTLS(servers []nginxServer) bool {
	return slices.ContainsFunc(servers, func(s nginxServer) bool { return s.TLS })
}

func defaultHeaderValue(h string) string {
	switch strings.ToLower(h) {
	case "x-content-type-options":
		return "nosniff"
	case "x-frame-options":
		return "SAMEORIGIN"
	case "referrer-policy":
		return "strict-origin-when-cross-origin"
	case "content-security-policy":
		return "default-src 'self'"
	case "permissions-policy":
		return "geolocation=(), camera=(), microphone=()"
	}
	return "..."
}

// accessRestricted reports whether a location (or its server) limits access
// with deny, auth_basic or loopback-only listen directives.
func accessRestricted(parents []*Directive) bool {
	for i := len(parents) - 1; i >= 0; i-- {
		p := parents[i]
		for _, d := range p.Block {
			switch d.Name {
			case "deny":
				if d.Arg(0) == "all" {
					return true
				}
			case "auth_basic":
				if d.Arg(0) != "off" {
					return true
				}
			case "auth_request":
				return true
			}
		}
		if p.Name == "server" {
			listens := find(p.Block, "listen")
			if len(listens) > 0 && !slices.ContainsFunc(listens, func(l *Directive) bool { return !listenLocal(l.Arg(0)) }) {
				return true
			}
			return false
		}
	}
	return false
}

var nginxVersionRe = regexp.MustCompile(`(?:nginx|openresty)/(\d+\.\d+\.\d+)`)

// parseNginxVersion extracts the version from `nginx -v` output.
func parseNginxVersion(out string) string {
	if m := nginxVersionRe.FindStringSubmatch(out); m != nil {
		return m[1]
	}
	return ""
}

// eolFinding checks a version against endoflife.date cycles.
func eolFinding(product, who, version, subject, check string, cycles []feeds.Cycle, now time.Time) (finding.Finding, bool) {
	parts := strings.Split(version, ".")
	if len(parts) < 2 {
		return finding.Finding{}, false
	}
	cycle := parts[0] + "." + parts[1]
	for _, c := range cycles {
		if c.Cycle != cycle {
			continue
		}
		ended := c.IsEOL || (c.EOL != nil && !c.EOL.After(now))
		if !ended {
			return finding.Finding{}, false
		}
		when := ""
		if c.EOL != nil {
			when = " since " + c.EOL.Format("2006-01-02")
		}
		return finding.Finding{
			Check: check, Subject: subject, Severity: finding.Medium,
			Title:      fmt.Sprintf("%s: version %s is end of life%s", who, version, when),
			Detail:     fmt.Sprintf("The %s %s branch no longer receives security fixes. Latest release: %s.", product, cycle, orUnknown(c.Latest)),
			Fix:        &finding.Fix{Note: "Upgrade to a supported branch from your distribution or the vendor repository."},
			References: []string{"https://endoflife.date/" + product},
		}, true
	}
	return finding.Finding{}, false
}

// nginxImage reports whether a container image runs nginx.
func nginxImage(ref string) bool {
	return imageMatches(ref, "nginx", "openresty", "nginx-proxy-manager")
}

// checkNginx finds nginx on the host and in containers and checks each.
func (st *run) checkNginx() int {
	env, r := st.env, st.r
	cfg := env.Config.Apps.Nginx
	o := nginxOpts{RequireHeaders: cfg.RequireHeaders, IgnoreServers: cfg.IgnoreServers, CertWarnDays: env.Config.Surface.CertWarnDays, Now: st.now}
	if o.CertWarnDays <= 0 {
		o.CertWarnDays = 21
	}
	var instances []nginxInstance

	if env.Opts.Wants("nginx") {
		for _, bin := range []string{"nginx", "openresty"} {
			if _, ok := env.Run.LookPath(bin); !ok {
				continue
			}
			in, err := st.hostNginx(bin)
			if err != nil {
				r.Warn("%s: %v", bin, err)
				continue
			}
			instances = append(instances, in)
			break
		}
	}
	if st.api != nil && cfg.Containers {
		for _, c := range st.containers(nginxImage) {
			npm := isNPMImage(imageRef(c))
			if !env.Opts.Wants("nginx") && !(npm && env.Opts.Wants("npm")) {
				continue
			}
			in, err := st.containerNginx(c)
			if err != nil {
				r.Warn("nginx in %s: %v", containerName(c), err)
				continue
			}
			instances = append(instances, in)
			if !npm {
				st.containerPosture(c)
			}
		}
	}
	if len(instances) == 0 {
		if env.Opts.Wants("nginx") {
			r.Info("nginx not found")
		}
		return 0
	}
	var cycles []feeds.Cycle
	for _, in := range instances {
		r.Info("nginx %s (%s): %d server blocks", orUnknown(in.Version), in.Label, len(in.Config.Servers()))
		for _, e := range in.Config.Errors {
			r.Warn("nginx (%s): %s", in.Label, e)
		}
		rs := analyzeNginx(in, o)
		if in.Version != "" {
			if cycles == nil {
				fc := feeds.For(env, r)
				cycles, _ = fc.EOL(st.ctx, "nginx")
				fc.ReportTo(nil)
			}
			who := "nginx"
			if in.Label != "host" {
				who = "nginx (" + strings.TrimPrefix(in.Label, "container/") + ")"
			}
			if f, ok := eolFinding("nginx", who, in.Version, "nginx:"+in.Label+":eol", "nginx.eol", cycles, st.now); ok {
				rs.find(f)
			} else if len(cycles) > 0 {
				rs.pass("nginx.eol", who+": version "+in.Version+" is supported")
			}
		}
		emit(r, rs)
	}
	return len(instances)
}

func (st *run) hostNginx(bin string) (nginxInstance, error) {
	env := st.env
	in := nginxInstance{Label: "host", ReadFile: env.FS.ReadFile}
	if res, err := env.Run.Run(st.ctx, bin, "-v"); err == nil {
		in.Version = parseNginxVersion(string(res.Stderr) + string(res.Stdout))
	}
	res, err := env.Run.Run(st.ctx, bin, "-T")
	if err == nil && res.ExitCode == 0 {
		files, order := SplitNginxDump(string(res.Stdout))
		if len(order) > 0 {
			in.Config = LoadNginx(files, order[0])
			return in, nil
		}
	}
	// nginx -T fails when the config does not pass `nginx -t`; read the files.
	main := "/etc/nginx/nginx.conf"
	if bin == "openresty" {
		main = "/usr/local/openresty/nginx/conf/nginx.conf"
	}
	if !env.FS.Exists(main) {
		return in, fmt.Errorf("%s -T failed and %s does not exist", bin, main)
	}
	files := collectNginxFiles(main, env.FS.ReadFile, env.FS.Glob)
	in.Config = LoadNginx(files, main)
	if res.ExitCode != 0 {
		in.Config.Errors = append(in.Config.Errors, "nginx -T failed: "+firstLine(string(res.Stderr)))
	}
	return in, nil
}

func (st *run) containerNginx(c docker.ContainerJSON) (nginxInstance, error) {
	id := c.ID
	in := nginxInstance{
		Label: "container/" + containerName(c),
		NPM:   isNPMImage(imageRef(c)),
		ReadFile: func(p string) ([]byte, error) {
			return st.api.ReadFile(st.ctx, id, p, 1<<20)
		},
	}
	if so, se, _, err := st.api.Exec(st.ctx, id, "nginx", "-v"); err == nil {
		in.Version = parseNginxVersion(string(se) + string(so))
	}
	so, se, code, err := st.api.Exec(st.ctx, id, "nginx", "-T")
	if err == nil && code == 0 {
		files, order := SplitNginxDump(string(so))
		if len(order) > 0 {
			in.Config = LoadNginx(files, order[0])
			return in, nil
		}
	}
	// No shell tools in the image, or the config test failed: copy /etc/nginx out.
	raw, rerr := st.api.ReadFiles(st.ctx, id, "/etc/nginx", 1<<20, func(p string) bool { return true })
	if rerr != nil || len(raw) == 0 {
		if err == nil {
			err = fmt.Errorf("nginx -T exited %d: %s", code, firstLine(string(se)))
		}
		return in, err
	}
	files := map[string]string{}
	for p, b := range raw {
		files[p] = string(b)
	}
	in.Config = LoadNginx(files, "/etc/nginx/nginx.conf")
	return in, nil
}

// collectNginxFiles reads main and every file its include globs match.
func collectNginxFiles(main string, read func(string) ([]byte, error), glob func(string) ([]string, error)) map[string]string {
	files := map[string]string{}
	prefix := path.Dir(main)
	queue := []string{main}
	for len(queue) > 0 && len(files) < 500 {
		p := queue[0]
		queue = queue[1:]
		if _, done := files[p]; done {
			continue
		}
		b, err := read(p)
		if err != nil {
			continue
		}
		files[p] = string(b)
		block, err := ParseNginx(p, string(b))
		if err != nil {
			continue
		}
		walk(block, func(d *Directive, _ []*Directive) {
			if d.Name != "include" || len(d.Args) == 0 {
				return
			}
			pat := d.Args[0]
			if !path.IsAbs(pat) {
				pat = path.Join(prefix, pat)
			}
			if m, err := glob(pat); err == nil {
				queue = append(queue, m...)
			}
		})
	}
	return files
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

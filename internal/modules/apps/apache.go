// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package apps

import (
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/TRC-Loop/vetctl/internal/docker"
	"github.com/TRC-Loop/vetctl/internal/feeds"
	"github.com/TRC-Loop/vetctl/internal/finding"
)

const apacheDocs = "https://httpd.apache.org/docs/2.4/mod/"

// apacheInstance is one Apache httpd (host or container).
type apacheInstance struct {
	Label    string
	Version  string
	Ctl      string // apachectl, apache2ctl or httpd, for fix commands
	Config   *ApacheConfig
	ReadFile func(p string) ([]byte, error)
}

// sslProtocols evaluates an SSLProtocol value into the enabled protocols.
func sslProtocols(args []string) []string {
	enabled := map[string]bool{}
	all := []string{"TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"}
	for _, a := range args {
		op := byte('+')
		if a != "" && (a[0] == '+' || a[0] == '-') {
			op, a = a[0], a[1:]
		}
		names := []string{a}
		if strings.EqualFold(a, "all") {
			names = all
		}
		for _, n := range names {
			for _, canon := range append(all, "SSLv3", "SSLv2") {
				if strings.EqualFold(n, canon) {
					enabled[canon] = op == '+'
				}
			}
		}
	}
	var out []string
	for _, p := range append([]string{"SSLv2", "SSLv3"}, all...) {
		if enabled[p] {
			out = append(out, p)
		}
	}
	return out
}

func isTLSVhost(v *Directive) bool {
	for _, a := range v.Args {
		if strings.HasSuffix(a, ":443") {
			return true
		}
	}
	if e := lastValue(v.Block, "sslengine"); len(e) > 0 && strings.EqualFold(e[0], "on") {
		return true
	}
	return false
}

func vhostLabel(v *Directive) string {
	name := ""
	if sn := lastValue(v.Block, "servername"); len(sn) > 0 {
		name = sn[0]
	}
	addr := strings.Join(v.Args, " ")
	if name == "" {
		return addr
	}
	port := "80"
	if i := strings.LastIndex(addr, ":"); i >= 0 {
		port = addr[i+1:]
	}
	return name + ":" + port
}

func hasHeader(block []*Directive, header string) bool {
	found := false
	walk(block, func(d *Directive, _ []*Directive) {
		if d.Name != "header" {
			return
		}
		for _, a := range d.Args {
			if strings.EqualFold(a, header) {
				found = true
			}
		}
	})
	return found
}

// analyzeApache checks one Apache instance.
func analyzeApache(in apacheInstance, warnDays int, now time.Time) results {
	var rs results
	cfg := in.Config
	who := "apache"
	if in.Label != "host" {
		who = "apache (" + strings.TrimPrefix(in.Label, "container/") + ")"
	}
	subj := func(check string) string { return "apache:" + in.Label + ":" + check }
	reload := in.Ctl + " configtest && " + in.Ctl + " graceful"
	globals := cfg.globals()

	tokens := "Full"
	if v := lastValue(globals, "servertokens"); len(v) > 0 {
		tokens = v[0]
	}
	if t := strings.ToLower(tokens); t != "prod" && t != "productonly" {
		rs.find(finding.Finding{
			Check: "apache.server_tokens", Subject: subj("server_tokens"), Severity: finding.Medium,
			Title:      who + ": ServerTokens " + tokens + " (version disclosed)",
			Detail:     "Apache sends its version, OS and module versions in the Server header, which helps attackers pick exploits.",
			Fix:        &finding.Fix{Diff: "- ServerTokens " + tokens + "\n+ ServerTokens Prod", Commands: []string{reload}},
			References: []string{apacheDocs + "core.html#servertokens"},
		})
	} else {
		rs.pass("apache.server_tokens", who+": ServerTokens Prod")
	}
	if v := lastValue(globals, "serversignature"); len(v) > 0 && !strings.EqualFold(v[0], "off") {
		rs.find(finding.Finding{
			Check: "apache.server_signature", Subject: subj("server_signature"), Severity: finding.Low,
			Title: who + ": ServerSignature " + v[0] + " (version on error pages)",
			Fix:   &finding.Fix{Diff: "- ServerSignature " + v[0] + "\n+ ServerSignature Off", Commands: []string{reload}},
		})
	} else {
		rs.pass("apache.server_signature", who+": ServerSignature Off")
	}
	trace := "On"
	if v := lastValue(globals, "traceenable"); len(v) > 0 {
		trace = v[0]
	}
	if !strings.EqualFold(trace, "off") {
		rs.find(finding.Finding{
			Check: "apache.trace", Subject: subj("trace"), Severity: finding.Medium,
			Title:      who + ": TRACE method enabled",
			Detail:     "HTTP TRACE echoes requests back and has been used in cross-site tracing attacks. It is on by default.",
			Fix:        &finding.Fix{Diff: "+ TraceEnable Off", Commands: []string{reload}},
			References: []string{apacheDocs + "core.html#traceenable"},
		})
	} else {
		rs.pass("apache.trace", who+": TRACE disabled")
	}

	// Options Indexes and AllowOverride All on /.
	var indexes []string
	overrideRoot := false
	walk(cfg.Root, func(d *Directive, parents []*Directive) {
		switch d.Name {
		case "options":
			for _, a := range d.Args {
				if strings.EqualFold(a, "indexes") || strings.EqualFold(a, "+indexes") || strings.EqualFold(a, "all") {
					where := d.Where()
					if len(parents) > 0 {
						p := parents[len(parents)-1]
						where = "<" + p.Name + " " + strings.Join(p.Args, " ") + "> " + d.Where()
					}
					indexes = append(indexes, where)
					break
				}
			}
		case "allowoverride":
			if len(parents) > 0 {
				p := parents[len(parents)-1]
				if p.Name == "directory" && p.Arg(0) == "/" && strings.EqualFold(d.Arg(0), "all") {
					overrideRoot = true
				}
			}
		}
	})
	if len(indexes) > 0 {
		rs.find(finding.Finding{
			Check: "apache.indexes", Subject: subj("indexes"), Severity: finding.Medium,
			Title:      who + ": directory listing enabled (Options Indexes)",
			Detail:     "Directory listings expose file names such as backups and config files. At: " + truncList(indexes, 6),
			Fix:        &finding.Fix{Diff: "- Options Indexes FollowSymLinks\n+ Options -Indexes +FollowSymLinks", Commands: []string{reload}},
			References: []string{apacheDocs + "core.html#options"},
		})
	} else {
		rs.pass("apache.indexes", who+": no directory listings")
	}
	if overrideRoot {
		rs.find(finding.Finding{
			Check: "apache.allowoverride_root", Subject: subj("allowoverride_root"), Severity: finding.Low,
			Title:  who + ": AllowOverride All on <Directory />",
			Detail: ".htaccess files anywhere on the filesystem can change the server configuration.",
			Fix:    &finding.Fix{Diff: "  <Directory />\n-     AllowOverride All\n+     AllowOverride None\n      Require all denied\n  </Directory>"},
		})
	}

	// server-status and server-info handlers.
	var exposed []string
	walk(cfg.Root, func(d *Directive, _ []*Directive) {
		if d.Name != "location" && d.Name != "locationmatch" {
			return
		}
		h := lastValue(d.Block, "sethandler")
		if len(h) == 0 || (!strings.EqualFold(h[0], "server-status") && !strings.EqualFold(h[0], "server-info")) {
			return
		}
		restricted := false
		walk(d.Block, func(x *Directive, _ []*Directive) {
			if x.Name == "require" && len(x.Args) > 0 {
				switch strings.ToLower(x.Args[0]) {
				case "local", "ip", "host", "valid-user", "user", "group", "env":
					restricted = true
				case "all":
					if strings.EqualFold(x.Arg(1), "denied") {
						restricted = true
					}
				}
			}
			if x.Name == "deny" && strings.EqualFold(x.Arg(1), "all") {
				restricted = true
			}
		})
		if !restricted {
			exposed = append(exposed, h[0]+" at "+d.Arg(0)+" ("+d.Where()+")")
		}
	})
	if len(exposed) > 0 {
		rs.find(finding.Finding{
			Check: "apache.status", Subject: subj("status"), Severity: finding.Medium,
			Title:      who + ": " + exposed[0][:strings.Index(exposed[0], " ")] + " reachable without access control",
			Detail:     "Status pages reveal client IPs, requested URLs and server internals. Found: " + truncList(exposed, 4),
			Fix:        &finding.Fix{Diff: "  <Location /server-status>\n      SetHandler server-status\n+     Require local\n  </Location>", Commands: []string{reload}},
			References: []string{apacheDocs + "mod_status.html"},
		})
	}

	// TLS virtual hosts.
	globalProto := lastValue(globals, "sslprotocol")
	globalCipher := lastValue(globals, "sslciphersuite")
	var topLevel []*Directive
	for _, d := range globals {
		if d.Block == nil {
			topLevel = append(topLevel, d)
		}
	}
	globalHSTS := hasHeader(topLevel, "Strict-Transport-Security")
	var weakProto, weakCipher, noHSTS []string
	certs := map[string]string{}
	tlsCount := 0
	for _, v := range cfg.vhosts() {
		if !isTLSVhost(v) {
			continue
		}
		tlsCount++
		label := vhostLabel(v)
		proto := lastValue(v.Block, "sslprotocol")
		if proto == nil {
			proto = globalProto
		}
		if proto == nil {
			proto = []string{"all", "-SSLv3"} // mod_ssl default in 2.4
		}
		var bad []string
		for _, p := range sslProtocols(proto) {
			if p == "SSLv2" || p == "SSLv3" || p == "TLSv1" || p == "TLSv1.1" {
				bad = append(bad, p)
			}
		}
		if len(bad) > 0 {
			weakProto = append(weakProto, label+" ("+strings.Join(bad, " ")+")")
		}
		cipher := lastValue(v.Block, "sslciphersuite")
		if cipher == nil {
			cipher = globalCipher
		}
		if len(cipher) > 0 {
			if w := weakCiphers(cipher[len(cipher)-1]); len(w) > 0 {
				weakCipher = append(weakCipher, label+" ("+truncList(w, 4)+")")
			}
		}
		if !globalHSTS && !hasHeader(v.Block, "Strict-Transport-Security") {
			noHSTS = append(noHSTS, label)
		}
		if c := lastValue(v.Block, "sslcertificatefile"); len(c) > 0 {
			certs[c[0]] = label
		}
	}
	if len(weakProto) > 0 {
		rs.find(finding.Finding{
			Check: "apache.ssl_protocol", Subject: subj("ssl_protocol"), Severity: finding.High,
			Title: who + ": legacy TLS protocols enabled",
			Detail: "TLS 1.0, TLS 1.1 and SSL are deprecated (RFC 8996). OpenSSL 3 may already refuse them at its default security level, " +
				"but the configuration still allows them. Affected: " + truncList(weakProto, 6),
			Fix:        &finding.Fix{Diff: "- SSLProtocol all -SSLv3\n+ SSLProtocol -all +TLSv1.2 +TLSv1.3", Commands: []string{reload}},
			References: []string{"https://ssl-config.mozilla.org/#server=apache", apacheDocs + "mod_ssl.html#sslprotocol"},
		})
	} else if tlsCount > 0 {
		rs.pass("apache.ssl_protocol", who+": only modern TLS protocols")
	}
	if len(weakCipher) > 0 {
		rs.find(finding.Finding{
			Check: "apache.ssl_ciphers", Subject: subj("ssl_ciphers"), Severity: finding.High,
			Title:  who + ": weak TLS ciphers enabled",
			Detail: "The cipher list allows broken algorithms (RC4, DES, 3DES, MD5, NULL or EXPORT). Affected: " + truncList(weakCipher, 6),
			Fix: &finding.Fix{Note: "Use the Mozilla intermediate configuration:",
				Diff:     "+ SSLCipherSuite ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305\n+ SSLHonorCipherOrder off",
				Commands: []string{reload}},
			References: []string{"https://ssl-config.mozilla.org/#server=apache"},
		})
	} else if tlsCount > 0 {
		rs.pass("apache.ssl_ciphers", who+": no weak TLS ciphers")
	}
	if len(noHSTS) > 0 {
		rs.find(finding.Finding{
			Check: "apache.hsts", Subject: subj("hsts"), Severity: finding.Medium,
			Title:  fmt.Sprintf("%s: %d TLS %s without HSTS", who, len(noHSTS), plural(len(noHSTS), "virtual host", "virtual hosts")),
			Detail: "Without Strict-Transport-Security, browsers can be downgraded to plain HTTP on first contact. Affected: " + truncList(noHSTS, 8),
			Fix: &finding.Fix{Note: "Needs mod_headers (a2enmod headers on Debian and Ubuntu).",
				Diff:     "  <VirtualHost *:443>\n+     Header always set Strict-Transport-Security \"max-age=63072000\"",
				Commands: []string{reload}},
		})
	} else if tlsCount > 0 {
		rs.pass("apache.hsts", who+": HSTS set on TLS virtual hosts")
	}

	paths := make([]string, 0, len(certs))
	for p := range certs {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		if in.ReadFile == nil || strings.Contains(p, "${") {
			continue
		}
		data, err := in.ReadFile(p)
		if err != nil {
			continue
		}
		cert, err := leafCert(data)
		if err != nil {
			continue
		}
		sev, msg := certExpiry(cert.NotAfter, now, warnDays)
		if sev == finding.None {
			rs.pass("apache.certificate", who+": certificate "+p+" "+msg)
			continue
		}
		rs.find(finding.Finding{
			Check: "apache.certificate", Subject: subj("cert:" + p), Severity: sev,
			Title:    fmt.Sprintf("%s: certificate %s %s", who, path.Base(path.Dir(p))+"/"+path.Base(p), msg),
			Detail:   fmt.Sprintf("Certificate %s used by %s %s.", p, certs[p], msg),
			Fix:      &finding.Fix{Note: "Renew the certificate and reload Apache. For Let's Encrypt:", Commands: []string{"certbot renew", reload}},
			Evidence: map[string]any{"not_after": cert.NotAfter.Format(time.RFC3339), "issuer": cert.Issuer.CommonName},
		})
	}
	return rs
}

var apacheVersionRe = regexp.MustCompile(`Apache/(\d+\.\d+\.\d+)`)
var apacheDefineRe = regexp.MustCompile(`-D (HTTPD_ROOT|SERVER_CONFIG_FILE)="([^"]+)"`)

// parseApacheV extracts version, root and config file from `apachectl -V`.
func parseApacheV(out string) (version, root, conf string) {
	if m := apacheVersionRe.FindStringSubmatch(out); m != nil {
		version = m[1]
	}
	for _, m := range apacheDefineRe.FindAllStringSubmatch(out, -1) {
		switch m[1] {
		case "HTTPD_ROOT":
			root = m[2]
		case "SERVER_CONFIG_FILE":
			conf = m[2]
		}
	}
	if conf != "" && !path.IsAbs(conf) && root != "" {
		conf = path.Join(root, conf)
	}
	return
}

// parseApacheModules parses `apachectl -M` output into module names.
func parseApacheModules(out string) map[string]bool {
	mods := map[string]bool{}
	for line := range strings.SplitSeq(out, "\n") {
		f := strings.Fields(line)
		if len(f) >= 2 && strings.HasSuffix(f[0], "_module") && strings.HasPrefix(f[1], "(") {
			mods[f[0]] = true
		}
	}
	if len(mods) == 0 {
		return nil
	}
	return mods
}

// hostSource reads host files through sysx.FS.
type hostSource struct{ st *run }

func (h hostSource) Read(p string) ([]byte, error)         { return h.st.env.FS.ReadFile(p) }
func (h hostSource) Glob(pattern string) ([]string, error) { return h.st.env.FS.Glob(pattern) }

// apacheImage reports whether a container image runs Apache httpd.
func apacheImage(ref string) bool {
	if imageMatches(ref, "httpd", "apache") || strings.Contains(strings.ToLower(ref), "-apache") {
		return true
	}
	if imageMatches(ref, "wordpress", "nextcloud", "drupal", "joomla") {
		return !strings.Contains(strings.ToLower(ref), "fpm")
	}
	return false
}

// checkApache finds Apache on the host and in containers and checks each.
func (st *run) checkApache() int {
	env, r := st.env, st.r
	cfg := env.Config.Apps.Apache
	var instances []apacheInstance
	for _, ctl := range []string{"apache2ctl", "apachectl", "httpd"} {
		if _, ok := env.Run.LookPath(ctl); !ok {
			continue
		}
		in := apacheInstance{Label: "host", Ctl: ctl, ReadFile: env.FS.ReadFile}
		var root, conf string
		if res, err := env.Run.Run(st.ctx, ctl, "-V"); err == nil {
			in.Version, root, conf = parseApacheV(string(res.Stdout) + string(res.Stderr))
		}
		var mods map[string]bool
		if res, err := env.Run.Run(st.ctx, ctl, "-M"); err == nil && res.ExitCode == 0 {
			mods = parseApacheModules(string(res.Stdout))
		}
		if conf == "" {
			for _, c := range []string{"/etc/apache2/apache2.conf", "/etc/httpd/conf/httpd.conf", "/usr/local/apache2/conf/httpd.conf"} {
				if env.FS.Exists(c) {
					conf = c
					break
				}
			}
		}
		if conf == "" {
			continue
		}
		if root == "" {
			root = path.Dir(conf)
			if strings.HasSuffix(root, "/conf") {
				root = path.Dir(root)
			}
		}
		in.Config = LoadApache(hostSource{st}, conf, root, mods)
		instances = append(instances, in)
		break
	}
	if st.api != nil && cfg.Containers {
		for _, c := range st.containers(apacheImage) {
			if in, ok := st.containerApache(c); ok {
				instances = append(instances, in)
				st.containerPosture(c)
			}
		}
	}
	if len(instances) == 0 {
		r.Info("apache not found")
		return 0
	}
	warn := env.Config.Surface.CertWarnDays
	if warn <= 0 {
		warn = 21
	}
	var cycles []feeds.Cycle
	for _, in := range instances {
		r.Info("apache %s (%s): %d virtual hosts", orUnknown(in.Version), in.Label, len(in.Config.vhosts()))
		for _, e := range in.Config.Errors {
			r.Warn("apache (%s): %s", in.Label, e)
		}
		rs := analyzeApache(in, warn, st.now)
		if in.Version != "" {
			if cycles == nil {
				fc := feeds.For(env, r)
				cycles, _ = fc.EOL(st.ctx, "apache-http-server")
				fc.ReportTo(nil)
			}
			who := "apache"
			if in.Label != "host" {
				who = "apache (" + strings.TrimPrefix(in.Label, "container/") + ")"
			}
			if f, ok := eolFinding("apache-http-server", who, in.Version, "apache:"+in.Label+":eol", "apache.eol", cycles, st.now); ok {
				rs.find(f)
			}
		}
		emit(r, rs)
	}
	return len(instances)
}

func (st *run) containerApache(c docker.ContainerJSON) (apacheInstance, bool) {
	id := c.ID
	in := apacheInstance{
		Label: "container/" + containerName(c),
		Ctl:   "docker exec " + containerName(c) + " apachectl",
		ReadFile: func(p string) ([]byte, error) {
			return st.api.ReadFile(st.ctx, id, p, 1<<20)
		},
	}
	var root, conf string
	var mods map[string]bool
	for _, ctl := range []string{"httpd", "apache2ctl", "apachectl"} {
		so, se, code, err := st.api.Exec(st.ctx, id, ctl, "-V")
		if err != nil || code != 0 {
			continue
		}
		in.Version, root, conf = parseApacheV(string(so) + string(se))
		if so, _, code, err := st.api.Exec(st.ctx, id, ctl, "-M"); err == nil && code == 0 {
			mods = parseApacheModules(string(so))
		}
		break
	}
	candidates := []string{"/usr/local/apache2/conf/httpd.conf", "/etc/apache2/apache2.conf", "/etc/httpd/conf/httpd.conf"}
	if conf != "" {
		candidates = append([]string{conf}, candidates...)
	}
	for _, cf := range candidates {
		dir := path.Dir(cf)
		if strings.HasSuffix(dir, "/conf") {
			dir = path.Dir(dir)
		}
		raw, err := st.api.ReadFiles(st.ctx, id, dir, 1<<20, func(p string) bool {
			return !strings.Contains(p, "/htdocs/") && !strings.Contains(p, "/logs/")
		})
		if err != nil || raw[cf] == nil {
			continue
		}
		r := root
		if r == "" {
			r = dir
		}
		in.Config = LoadApache(mapSource(raw), cf, r, mods)
		return in, true
	}
	st.r.Debug("apache config not found in container %s", containerName(c))
	return in, false
}

// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package apps

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TRC-Loop/vetctl/internal/finding"
)

var testNow = time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)

// selfSigned returns a PEM certificate valid until notAfter.
func selfSigned(t *testing.T, notAfter time.Time, names ...string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test"},
		DNSNames:     names,
		NotBefore:    notAfter.Add(-90 * 24 * time.Hour),
		NotAfter:     notAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func checks(rs results) map[string]finding.Finding {
	out := map[string]finding.Finding{}
	for _, f := range rs.findings() {
		out[f.Check] = f
	}
	return out
}

func TestTokenizeAndParse(t *testing.T) {
	src := `
# comment
http {
    log_format main '$remote_addr "$request"';
    server {
        listen 443 ssl http2; # trailing comment
        set $x "a;b{c}";
        rewrite ^/(.*)$ /index.php?q=$1 last;
        access_by_lua_block { if x then y() end }
        location ~ "^/a{2,3}$" { return 204; }
    }
}`
	block, err := ParseNginx("t.conf", src)
	if err != nil {
		t.Fatal(err)
	}
	http := first(block, "http")
	if http == nil || len(http.Block) != 2 {
		t.Fatalf("http block: %+v", http)
	}
	srv := first(http.Block, "server")
	if l := first(srv.Block, "listen"); l == nil || !slices.Equal(l.Args, []string{"443", "ssl", "http2"}) {
		t.Errorf("listen = %+v", l)
	}
	if s := first(srv.Block, "set"); s.Arg(1) != "a;b{c}" {
		t.Errorf("set arg = %q", s.Arg(1))
	}
	if lua := first(srv.Block, "access_by_lua_block"); lua == nil || !lua.IsBlock() {
		t.Error("lua block not skipped")
	}
	if loc := first(srv.Block, "location"); loc.Arg(1) != "^/a{2,3}$" || first(loc.Block, "return") == nil {
		t.Errorf("location = %+v", loc)
	}
	if lf := first(http.Block, "log_format"); lf.Line != 4 {
		t.Errorf("line = %d", lf.Line)
	}

	for _, bad := range []string{"server {", "}", "listen 80", "a 'b"} {
		if _, err := ParseNginx("bad.conf", bad); err == nil {
			t.Errorf("%q: expected error", bad)
		}
	}
}

func loadDump(t *testing.T) *NginxConfig {
	t.Helper()
	b, err := os.ReadFile("testdata/nginx-T.txt")
	if err != nil {
		t.Fatal(err)
	}
	files, order := SplitNginxDump(string(b))
	if len(order) != 4 || order[0] != "/etc/nginx/nginx.conf" {
		t.Fatalf("order = %v", order)
	}
	cfg := LoadNginx(files, order[0])
	if len(cfg.Errors) > 0 {
		t.Fatalf("errors: %v", cfg.Errors)
	}
	return cfg
}

func TestLoadNginxIncludes(t *testing.T) {
	cfg := loadDump(t)
	servers := cfg.Servers()
	if len(servers) != 2 {
		t.Fatalf("servers = %d", len(servers))
	}
	if servers[1].File != "/etc/nginx/sites-enabled/secure" {
		t.Errorf("file = %s", servers[1].File)
	}
	if first(cfg.HTTP().Block, "types") == nil {
		t.Error("relative include mime.types not resolved")
	}
}

func TestAnalyzeNginx(t *testing.T) {
	cfg := loadDump(t)
	certs := map[string][]byte{"/etc/ssl/secure.pem": selfSigned(t, testNow.Add(5*24*time.Hour), "secure.example.com")}
	in := nginxInstance{Label: "host", Version: "1.24.0", Config: cfg, ReadFile: func(p string) ([]byte, error) {
		if b, ok := certs[p]; ok {
			return b, nil
		}
		return nil, errors.New("missing")
	}}
	rs := analyzeNginx(in, nginxOpts{RequireHeaders: []string{"Strict-Transport-Security", "X-Content-Type-Options", "X-Frame-Options"}, CertWarnDays: 21, Now: testNow})
	got := checks(rs)
	want := map[string]finding.Severity{
		"nginx.server_tokens":    finding.Medium,
		"nginx.ssl_protocols":    finding.High,
		"nginx.ssl_ciphers":      finding.High,
		"nginx.hsts":             finding.Medium,
		"nginx.security_headers": finding.Low,
		"nginx.autoindex":        finding.Medium,
		"nginx.stub_status":      finding.Medium,
		"nginx.certificate":      finding.High,
		"nginx.plain_upstream":   finding.Low,
		"nginx.default_server":   finding.Low,
	}
	for check, sev := range want {
		f, ok := got[check]
		if !ok {
			t.Errorf("missing finding %s", check)
			continue
		}
		if f.Severity != sev {
			t.Errorf("%s: severity %s, want %s", check, f.Severity, sev)
		}
		if f.Fix.Empty() {
			t.Errorf("%s: no fix", check)
		}
		if !strings.HasPrefix(f.Subject, "nginx:host:") {
			t.Errorf("%s: subject %q", check, f.Subject)
		}
	}
	if f := got["nginx.server_tokens"]; !strings.Contains(f.Detail, "example.com:80") || strings.Contains(f.Detail, "secure.example.com") {
		t.Errorf("server_tokens detail: %s", f.Detail)
	}
	if f := got["nginx.stub_status"]; strings.Contains(f.Detail, "secure") {
		t.Errorf("restricted stub_status reported: %s", f.Detail)
	}
	if f := got["nginx.security_headers"]; !strings.Contains(f.Detail, "X-Frame-Options") || strings.Contains(f.Detail, "X-Content-Type-Options") {
		t.Errorf("headers detail: %s", f.Detail)
	}
}

func TestAnalyzeNginxClean(t *testing.T) {
	src := `http {
  server_tokens off;
  ssl_protocols TLSv1.2 TLSv1.3;
  add_header Strict-Transport-Security "max-age=63072000" always;
  server { listen 443 ssl default_server; server_name a.example.com; }
}`
	cfg := LoadNginx(map[string]string{"/etc/nginx/nginx.conf": src}, "/etc/nginx/nginx.conf")
	rs := analyzeNginx(nginxInstance{Label: "host", Version: "1.27.0", Config: cfg}, nginxOpts{Now: testNow, CertWarnDays: 21})
	if fs := rs.findings(); len(fs) != 0 {
		t.Fatalf("unexpected findings: %+v", fs)
	}
}

func TestNginxDefaultProtocols(t *testing.T) {
	src := `http { server_tokens off; server { listen 443 ssl; add_header Strict-Transport-Security x; } }`
	cfg := LoadNginx(map[string]string{"/n.conf": src}, "/n.conf")
	old := checks(analyzeNginx(nginxInstance{Label: "host", Version: "1.18.0", Config: cfg}, nginxOpts{Now: testNow}))
	if f, ok := old["nginx.ssl_protocols"]; !ok || f.Severity != finding.Medium {
		t.Errorf("1.18 default protocols: %+v", f)
	}
	cur := checks(analyzeNginx(nginxInstance{Label: "host", Version: "1.25.3", Config: cfg}, nginxOpts{Now: testNow}))
	if _, ok := cur["nginx.ssl_protocols"]; ok {
		t.Error("1.25 defaults are modern")
	}
}

func TestHelpers(t *testing.T) {
	if got := weakCiphers("HIGH:!aNULL:!MD5:ECDHE-RSA-AES128-GCM-SHA256"); len(got) != 0 {
		t.Errorf("clean cipher list flagged: %v", got)
	}
	if got := weakCiphers("ECDHE+AESGCM:RC4-SHA:DES-CBC3-SHA:EXP-RC4-MD5"); len(got) != 3 {
		t.Errorf("weak = %v", got)
	}
	if got := weakProtocols([]string{"TLSv1.2", "TLSv1.1", "TLSv1.3"}); !slices.Equal(got, []string{"TLSv1.1"}) {
		t.Errorf("protocols = %v", got)
	}
	for in, want := range map[string]string{"443": "443", "[::]:443": "443", "127.0.0.1:8080": "8080", "127.0.0.1": "80", "unix:/x.sock": "unix"} {
		if got := listenPort(in); got != want {
			t.Errorf("listenPort(%q) = %q", in, got)
		}
	}
	for in, remote := range map[string]bool{
		"http://203.0.113.10:8080": true, "http://api.example.com/": true, "http://app:3000": false,
		"http://127.0.0.1:9000": false, "http://10.0.0.5": false, "https://x.example.com": false,
		"http://$upstream": false, "http://svc.internal": false,
	} {
		if _, got := remoteUpstream(in); got != remote {
			t.Errorf("remoteUpstream(%q) = %v", in, got)
		}
	}
	if v := parseNginxVersion("nginx version: nginx/1.24.0 (Ubuntu)"); v != "1.24.0" {
		t.Errorf("version = %q", v)
	}
	if v := parseNginxVersion("nginx version: openresty/1.25.3.1"); v != "1.25.3" {
		t.Errorf("openresty version = %q", v)
	}
	sev, _ := certExpiry(testNow.Add(-time.Hour), testNow, 21)
	if sev != finding.Critical {
		t.Errorf("expired = %s", sev)
	}
	sev, _ = certExpiry(testNow.Add(60*24*time.Hour), testNow, 21)
	if sev != finding.None {
		t.Errorf("valid = %s", sev)
	}
}

func TestCollectNginxFiles(t *testing.T) {
	files := map[string][]byte{
		"/etc/nginx/nginx.conf":     []byte("http { include conf.d/*.conf; }"),
		"/etc/nginx/conf.d/a.conf":  []byte("server { listen 80; include snippets/x; }"),
		"/etc/nginx/snippets/x":     []byte("autoindex on;"),
		"/etc/nginx/conf.d/b.other": []byte("ignored"),
	}
	src := mapSource(files)
	got := collectNginxFiles("/etc/nginx/nginx.conf", src.Read, src.Glob)
	if len(got) != 3 {
		t.Fatalf("collected %d files: %v", len(got), got)
	}
	cfg := LoadNginx(got, "/etc/nginx/nginx.conf")
	if !checksHas(analyzeNginx(nginxInstance{Label: "host", Config: cfg}, nginxOpts{Now: testNow}), "nginx.autoindex") {
		t.Error("autoindex from nested include not found")
	}
}

func checksHas(rs results, check string) bool {
	_, ok := checks(rs)[check]
	return ok
}

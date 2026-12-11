// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package apps

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/TRC-Loop/vetctl/internal/config"
	"github.com/TRC-Loop/vetctl/internal/docker"
	"github.com/TRC-Loop/vetctl/internal/feeds"
	"github.com/TRC-Loop/vetctl/internal/finding"
)

func TestApacheParseAndAnalyze(t *testing.T) {
	files := mapSource{}
	err := filepath.WalkDir("testdata/apache", func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		files["/etc/apache2"+strings.TrimPrefix(p, "testdata/apache")] = b
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	mods := map[string]bool{"status_module": true, "ssl_module": true}
	cfg := LoadApache(files, "/etc/apache2/apache2.conf", "/etc/apache2", mods)
	if len(cfg.Errors) > 0 {
		t.Fatalf("errors: %v", cfg.Errors)
	}
	if n := len(cfg.vhosts()); n != 2 {
		t.Fatalf("vhosts = %d", n)
	}
	certs := map[string][]byte{"/etc/ssl/shop.pem": selfSigned(t, testNow.Add(-24*time.Hour))}
	in := apacheInstance{Label: "host", Ctl: "apache2ctl", Config: cfg, ReadFile: func(p string) ([]byte, error) {
		if b, ok := certs[p]; ok {
			return b, nil
		}
		return nil, errors.New("missing")
	}}
	got := checks(analyzeApache(in, 21, testNow))
	want := map[string]finding.Severity{
		"apache.server_tokens":      finding.Medium,
		"apache.server_signature":   finding.Low,
		"apache.trace":              finding.Medium, // TraceEnable Off sits in an inactive IfModule
		"apache.indexes":            finding.Medium,
		"apache.allowoverride_root": finding.Low,
		"apache.status":             finding.Medium,
		"apache.ssl_protocol":       finding.High,
		"apache.ssl_ciphers":        finding.High,
		"apache.hsts":               finding.Medium,
		"apache.certificate":        finding.Critical,
	}
	for check, sev := range want {
		f, ok := got[check]
		if !ok {
			t.Errorf("missing %s", check)
			continue
		}
		if f.Severity != sev {
			t.Errorf("%s: %s, want %s", check, f.Severity, sev)
		}
	}
	if f := got["apache.hsts"]; !strings.Contains(f.Detail, "shop.example.com") || strings.Contains(f.Detail, "good.example.com") {
		t.Errorf("hsts detail: %s", f.Detail)
	}
	if f := got["apache.ssl_protocol"]; strings.Contains(f.Detail, "good.example.com") {
		t.Errorf("modern vhost flagged: %s", f.Detail)
	}
}

func TestApacheHelpers(t *testing.T) {
	if got := sslProtocols([]string{"all", "-SSLv3"}); !slices.Equal(got, []string{"TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"}) {
		t.Errorf("all -SSLv3 = %v", got)
	}
	if got := sslProtocols([]string{"-all", "+TLSv1.2"}); !slices.Equal(got, []string{"TLSv1.2"}) {
		t.Errorf("-all +TLSv1.2 = %v", got)
	}
	if got := splitApacheArgs(`Header always set X-Test "a b" 'c'`); !slices.Equal(got, []string{"Header", "always", "set", "X-Test", "a b", "c"}) {
		t.Errorf("split = %q", got)
	}
	v, root, conf := parseApacheV("Server version: Apache/2.4.58 (Ubuntu)\n -D HTTPD_ROOT=\"/etc/apache2\"\n -D SERVER_CONFIG_FILE=\"apache2.conf\"\n")
	if v != "2.4.58" || root != "/etc/apache2" || conf != "/etc/apache2/apache2.conf" {
		t.Errorf("parseApacheV = %q %q %q", v, root, conf)
	}
	mods := parseApacheModules("Loaded Modules:\n core_module (static)\n ssl_module (shared)\n")
	if !mods["ssl_module"] || len(mods) != 2 {
		t.Errorf("mods = %v", mods)
	}
	if !ifModuleActive("mod_ssl.c", mods) || ifModuleActive("!ssl_module", mods) || ifModuleActive("mod_x.c", mods) {
		t.Error("ifModuleActive")
	}
	if _, err := ParseApache("x", "<Directory />\n"); err == nil {
		t.Error("unclosed section accepted")
	}
	if !apacheImage("php:8.3-apache") || !apacheImage("httpd:2.4") || apacheImage("wordpress:6-fpm") || apacheImage("nginx") {
		t.Error("apacheImage")
	}
}

func npmContainer() docker.ContainerJSON {
	var c docker.ContainerJSON
	c.ID = "abc123def4567890"
	c.Name = "/npm"
	c.Config.Image = "jc21/nginx-proxy-manager:latest"
	c.NetworkSettings.Ports = map[string][]docker.PortBinding{
		"80/tcp":  {{HostIP: "0.0.0.0", HostPort: "80"}},
		"81/tcp":  {{HostIP: "0.0.0.0", HostPort: "81"}, {HostIP: "::", HostPort: "81"}},
		"443/tcp": {{HostIP: "0.0.0.0", HostPort: "443"}},
	}
	return c
}

func readTestdata(t *testing.T, names ...string) map[string]string {
	out := map[string]string{}
	for i, n := range names {
		b, err := os.ReadFile("testdata/" + n)
		if err != nil {
			t.Fatal(err)
		}
		out["/data/nginx/proxy_host/"+string(rune('1'+i))+".conf"] = string(b)
	}
	return out
}

func TestNPM(t *testing.T) {
	hosts := parseNPMHosts(readTestdata(t, "npm-proxy-host-1.conf", "npm-proxy-host-2.conf"))
	if len(hosts) != 2 {
		t.Fatalf("hosts = %d", len(hosts))
	}
	app := hosts[0]
	if app.label() != "app.example.com" || !app.ForceSSL || !app.HSTS || !app.BlockExploit || app.SSLCert == "" {
		t.Errorf("app host = %+v", app)
	}
	if p := hosts[1]; p.ForceSSL || p.HSTS || p.BlockExploit || p.Access || !p.adminish() {
		t.Errorf("portainer host = %+v", p)
	}

	certs := map[string][]byte{
		"/etc/letsencrypt/live/npm-1/fullchain.pem": selfSigned(t, testNow.Add(80*24*time.Hour)),
		"/etc/letsencrypt/live/npm-2/fullchain.pem": selfSigned(t, testNow.Add(5*24*time.Hour)),
	}
	f := npmFacts{
		Container:    npmContainer(),
		ImageCreated: testNow.Add(-200 * 24 * time.Hour),
		ProxyHosts:   readTestdata(t, "npm-proxy-host-1.conf", "npm-proxy-host-2.conf"),
		ReadCert:     func(p string) ([]byte, error) { return certs[p], nil },
	}
	rs := analyzeNPM(f, config.AppNPM{}, testNow)
	got := map[string]finding.Finding{}
	for _, x := range rs.findings() {
		got[x.Subject] = x
	}
	want := map[string]finding.Severity{
		"npm:npm:admin_public":                                    finding.High,
		"npm:npm:outdated":                                        finding.Medium,
		"npm:npm:portainer.example.com:force_ssl":                 finding.Medium,
		"npm:npm:portainer.example.com:hsts":                      finding.Low,
		"npm:npm:portainer.example.com:block_exploits":            finding.Low,
		"npm:npm:portainer.example.com:access_list":               finding.Medium,
		"npm:npm:cert:/etc/letsencrypt/live/npm-2/fullchain.pem": finding.High,
	}
	for s, sev := range want {
		if x, ok := got[s]; !ok || x.Severity != sev {
			t.Errorf("%s: got %+v, want %s", s, x.Severity, sev)
		}
	}
	if len(got) != len(want) {
		var keys []string
		for k := range got {
			keys = append(keys, k)
		}
		t.Errorf("unexpected findings: %v", keys)
	}
	if x := got["npm:npm:cert:/etc/letsencrypt/live/npm-2/fullchain.pem"]; !strings.Contains(x.Detail, "renewal is failing") {
		t.Errorf("cert detail: %s", x.Detail)
	}

	c := npmContainer()
	c.NetworkSettings.Ports["81/tcp"] = []docker.PortBinding{{HostIP: "127.0.0.1", HostPort: "81"}}
	c.Config.Image = "jc21/nginx-proxy-manager:2.12.1"
	rs = analyzeNPM(npmFacts{Container: c, ImageCreated: testNow.Add(-10 * 24 * time.Hour)}, config.AppNPM{}, testNow)
	if fs := rs.findings(); len(fs) != 0 {
		t.Errorf("clean NPM has findings: %+v", fs)
	}
}

func TestDockerContainer(t *testing.T) {
	var c docker.ContainerJSON
	c.ID = "1234567890abcdef"
	c.Name = "/web"
	c.Image = "sha256:aaa"
	c.Config.Image = "nginx"
	c.HostConfig.Privileged = true
	c.HostConfig.NetworkMode = "host"
	c.HostConfig.CapAdd = []string{"NET_ADMIN"}
	c.Mounts = []docker.Mount{
		{Type: "bind", Source: "/var/run/docker.sock", Destination: "/var/run/docker.sock"},
		{Type: "bind", Source: "/etc", Destination: "/host/etc", RW: true},
		{Type: "volume", Source: "/var/lib/docker/volumes/x", Destination: "/data", RW: true},
	}
	rs := analyzeContainer(c, testNow.Add(-400*24*time.Hour), config.AppDocker{}, testNow)
	got := checks(rs)
	want := map[string]finding.Severity{
		"docker.privileged":      finding.Critical,
		"docker.host_network":    finding.Medium,
		"docker.socket_mount":    finding.High,
		"docker.sensitive_mount": finding.High,
		"docker.root_user":       finding.Low,
		"docker.latest_tag":      finding.Low,
		"docker.restart_policy":  finding.Low,
		"docker.memory_limit":    finding.Low,
		"docker.image_age":       finding.Medium,
	}
	for check, sev := range want {
		if f, ok := got[check]; !ok || f.Severity != sev {
			t.Errorf("%s: got %v, want %s", check, f.Severity, sev)
		}
	}
	if _, ok := got["docker.capabilities"]; ok {
		t.Error("capabilities reported for a privileged container")
	}
	if f := got["docker.privileged"]; f.Subject != "docker:container/web:privileged" {
		t.Errorf("subject = %s", f.Subject)
	}

	allowed := config.AppDocker{AllowPrivileged: []string{"web"}, AllowSocketMount: []string{"web"}, AllowHostNetwork: []string{"web"}, AllowRoot: []string{"web"}}
	got = checks(analyzeContainer(c, time.Time{}, allowed, testNow))
	for _, check := range []string{"docker.privileged", "docker.socket_mount", "docker.host_network", "docker.root_user"} {
		if _, ok := got[check]; ok {
			t.Errorf("%s reported despite allow list", check)
		}
	}
	if _, ok := got["docker.capabilities"]; ok {
		t.Error("capabilities reported for an allowed privileged container")
	}
	c.HostConfig.Privileged = false
	if f, ok := checks(analyzeContainer(c, time.Time{}, config.AppDocker{}, testNow))["docker.capabilities"]; !ok || f.Severity != finding.High {
		t.Errorf("capabilities: %+v", f)
	}
}

func TestDockerDaemon(t *testing.T) {
	f := dockerFacts{
		DaemonJSONPath: "/etc/docker/daemon.json",
		DaemonJSON:     []byte(`{"hosts": ["unix:///var/run/docker.sock", "tcp://0.0.0.0:2375"], "live-restore": true}`),
		Socket:         "/var/run/docker.sock",
		SocketFound:    true,
		SocketMode:     0o666,
		Cmdlines:       [][]string{{"/usr/bin/dockerd", "-H", "fd://", "--containerd=/run/containerd/containerd.sock"}},
	}
	got := checks(analyzeDaemon(f))
	for check, sev := range map[string]finding.Severity{
		"docker.tcp_socket":        finding.Critical,
		"docker.socket_perms":      finding.Critical,
		"docker.userns_remap":      finding.Low,
		"docker.no_new_privileges": finding.Low,
		"docker.icc":               finding.Low,
		"docker.log_limits":        finding.Low,
	} {
		if x, ok := got[check]; !ok || x.Severity != sev {
			t.Errorf("%s: got %v, want %s", check, x.Severity, sev)
		}
	}
	if _, ok := got["docker.live_restore"]; ok {
		t.Error("live-restore is on")
	}

	f = dockerFacts{
		DaemonJSON: []byte(`{"userns-remap":"default","live-restore":true,"no-new-privileges":true,"icc":false,"log-opts":{"max-size":"10m"}}`),
		UnitLines:  []string{"/usr/bin/dockerd -H fd:// -H tcp://127.0.0.1:2376 --tlsverify"},
		SocketFound: true, SocketMode: 0o660,
	}
	if fs := analyzeDaemon(f).findings(); len(fs) != 0 {
		t.Errorf("hardened daemon has findings: %+v", fs)
	}
	if h, v := flagHosts([]string{"dockerd", "-Htcp://x:1", "--host=unix:///s"}); !slices.Equal(h, []string{"tcp://x:1", "unix:///s"}) || v {
		t.Errorf("flagHosts = %v %v", h, v)
	}
}

func TestImageHelpers(t *testing.T) {
	for ref, tag := range map[string]string{
		"nginx": "latest", "nginx:1.27": "1.27", "registry:5000/app": "latest", "registry:5000/app:v2": "v2",
		"jc21/nginx-proxy-manager@sha256:abc": "", "app:1.0@sha256:abc": "1.0",
	} {
		if got := imageTag(ref); got != tag {
			t.Errorf("imageTag(%q) = %q, want %q", ref, got, tag)
		}
	}
	if !isNPMImage("docker.io/jc21/nginx-proxy-manager:2") || isNPMImage("nginx:alpine") {
		t.Error("isNPMImage")
	}
	if !nginxImage("openresty/openresty:alpine") || nginxImage("postgres:16") {
		t.Error("nginxImage")
	}
}

func TestEOL(t *testing.T) {
	past := testNow.Add(-24 * time.Hour)
	cycles := []feeds.Cycle{{Cycle: "1.24", EOL: &past, Latest: "1.24.0"}, {Cycle: "1.27", IsEOL: false}}
	if f, ok := eolFinding("nginx", "nginx", "1.24.0", "s", "nginx.eol", cycles, testNow); !ok || f.Severity != finding.Medium {
		t.Errorf("1.24 should be EOL: %+v", f)
	}
	if _, ok := eolFinding("nginx", "nginx", "1.27.3", "s", "nginx.eol", cycles, testNow); ok {
		t.Error("1.27 is supported")
	}
}

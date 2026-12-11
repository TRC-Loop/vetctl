// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package versions

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/TRC-Loop/vetctl/internal/host"
	"github.com/TRC-Loop/vetctl/internal/inventory"
)

func TestParseRef(t *testing.T) {
	cases := map[string]Ref{
		"nginx":                              {"docker.io", "library/nginx", "latest"},
		"nginx:1.27":                         {"docker.io", "library/nginx", "1.27"},
		"jc21/nginx-proxy-manager:2":         {"docker.io", "jc21/nginx-proxy-manager", "2"},
		"ghcr.io/org/app:v1@sha256:abc":      {"ghcr.io", "org/app", "v1"},
		"localhost:5000/app":                 {"localhost:5000", "app", "latest"},
		"registry.example.com:5000/a/b:edge": {"registry.example.com:5000", "a/b", "edge"},
	}
	for in, want := range cases {
		if got := ParseRef(in); got != want {
			t.Errorf("ParseRef(%q) = %+v, want %+v", in, got, want)
		}
	}
	if d := ParseRef("nginx:1.27").Display(); d != "nginx" {
		t.Errorf("display = %q", d)
	}
}

func TestPURLs(t *testing.T) {
	deb := osPURL(inventory.Package{Name: "openssl", Version: "3.0.11-1~deb12u2", Arch: "amd64", Manager: "dpkg"},
		host.OS{ID: "debian", VersionID: "12"})
	if deb != "pkg:deb/debian/openssl@3.0.11-1~deb12u2?arch=amd64&distro=debian-12" {
		t.Errorf("deb purl = %s", deb)
	}
	rpm := osPURL(inventory.Package{Name: "openssl", Version: "1:3.0.7-27.el9", Arch: "x86_64", Manager: "rpm"},
		host.OS{ID: "rocky", VersionID: "9.4"})
	if rpm != "pkg:rpm/rocky/openssl@3.0.7-27.el9?arch=x86_64&distro=rocky-9.4&epoch=1" {
		t.Errorf("rpm purl = %s", rpm)
	}
	npm := depPURL(inventory.Dependency{Name: "@babel/core", Version: "7.0.0", Ecosystem: "npm"})
	if npm != "pkg:npm/%40babel/core@7.0.0" {
		t.Errorf("npm purl = %s", npm)
	}
	gomod := depPURL(inventory.Dependency{Name: "github.com/spf13/cobra", Version: "v1.10.2", Ecosystem: "Go"})
	if gomod != "pkg:golang/github.com/spf13/cobra@v1.10.2" {
		t.Errorf("go purl = %s", gomod)
	}
	py := depPURL(inventory.Dependency{Name: "Django_Rest", Version: "1.0", Ecosystem: "PyPI"})
	if py != "pkg:pypi/django-rest@1.0" {
		t.Errorf("pypi purl = %s", py)
	}
}

func TestParsers(t *testing.T) {
	apt := ParseAptUpgradable("Listing...\nopenssl/jammy-updates,jammy-security 3.0.2-0ubuntu1.15 amd64 [upgradable from: 3.0.2-0ubuntu1.14]\n")
	if apt["openssl"] != "3.0.2-0ubuntu1.15" {
		t.Errorf("apt = %v", apt)
	}
	dnf := ParseDnfCheckUpdate("\nopenssl.x86_64     1:3.0.7-27.el9     baseos\nkernel.x86_64  5.14.0-427.el9  baseos\n")
	if dnf["openssl"] != "1:3.0.7-27.el9" || dnf["kernel"] != "5.14.0-427.el9" {
		t.Errorf("dnf = %v", dnf)
	}
	apk := ParseApkVersion("Installed:                                Available:\nbusybox-1.36.1-r15                      < 1.36.1-r20\nlibcrypto3-3.3.1-r0 < 3.3.2-r0\n")
	if apk["busybox"] != "1.36.1-r20" || apk["libcrypto3"] != "3.3.2-r0" {
		t.Errorf("apk = %v", apk)
	}
	pac := ParsePacmanUpdates("openssl 3.3.1-1 -> 3.3.2-1\n")
	if pac["openssl"] != "3.3.2-1" {
		t.Errorf("pacman = %v", pac)
	}
}

func sample() *Inventory {
	return &Inventory{
		Schema:    1,
		Generated: time.Date(2026, 12, 11, 0, 0, 0, 0, time.UTC),
		Host:      host.Info{Hostname: "web1", OS: host.OS{ID: "debian", VersionID: "12"}},
		Items: []Item{
			{Kind: KindOS, Name: "openssl", Version: "3.0.11", PURL: "pkg:deb/debian/openssl@3.0.11", Vulns: []string{"CVE-2024-0001"}},
			{Kind: KindImage, Name: "nginx", Version: "1.27", PURL: "pkg:docker/library/nginx@sha256%3Aabc?tag=1.27", Update: "newer image"},
		},
	}
}

func TestExports(t *testing.T) {
	for _, f := range Formats {
		var buf bytes.Buffer
		if err := Write(&buf, sample(), f); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		if f == "csv" {
			lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
			if len(lines) != 3 || !strings.Contains(lines[1], "CVE-2024-0001") {
				t.Errorf("csv = %q", buf.String())
			}
			continue
		}
		var v map[string]any
		if err := json.Unmarshal(buf.Bytes(), &v); err != nil {
			t.Fatalf("%s: invalid JSON: %v", f, err)
		}
		switch f {
		case "cyclonedx":
			if v["bomFormat"] != "CycloneDX" || v["specVersion"] != "1.6" || len(v["components"].([]any)) != 2 {
				t.Errorf("cyclonedx = %v", v)
			}
			if _, ok := v["vulnerabilities"]; !ok {
				t.Error("cyclonedx: no vulnerabilities")
			}
		case "spdx":
			if v["spdxVersion"] != "SPDX-2.3" || len(v["packages"].([]any)) != 3 {
				t.Errorf("spdx = %v", v)
			}
		}
	}
	if err := Write(&bytes.Buffer{}, sample(), "xml"); err == nil {
		t.Error("unknown format accepted")
	}
}

func TestRegistryDigest(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			if r.URL.Query().Get("scope") != "repository:library/nginx:pull" {
				t.Errorf("scope = %s", r.URL.Query().Get("scope"))
			}
			w.Write([]byte(`{"token":"abc"}`))
		case "/v2/library/nginx/manifests/1.27":
			if r.Header.Get("Authorization") != "Bearer abc" {
				w.Header().Set("WWW-Authenticate", `Bearer realm="`+srv.URL+`/token",service="registry.test",scope="repository:library/nginx:pull"`)
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Docker-Content-Digest", "sha256:new")
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")
	reg := &Registry{Client: srv.Client(), Auth: "anonymous", Scheme: "http"}
	d, err := reg.Digest(context.Background(), Ref{Registry: host, Repo: "library/nginx", Tag: "1.27"})
	if err != nil {
		t.Fatal(err)
	}
	if d != "sha256:new" {
		t.Fatalf("digest = %s", d)
	}
	if digestKnown([]string{"nginx@sha256:old"}, d) {
		t.Error("old digest matched")
	}
}

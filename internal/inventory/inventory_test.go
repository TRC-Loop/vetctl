// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package inventory

import (
	"archive/tar"
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/TRC-Loop/vetctl/internal/config"
	"github.com/TRC-Loop/vetctl/internal/host"
	"github.com/TRC-Loop/vetctl/internal/scan"
	"github.com/TRC-Loop/vetctl/internal/sysx"
)

const dpkgStatus = `Package: libssl3
Status: install ok installed
Architecture: amd64
Source: openssl
Version: 3.0.13-1~deb12u1
Description: SSL shared libraries
 multi line description

Package: openssl
Status: install ok installed
Architecture: amd64
Version: 3.0.13-1~deb12u1

Package: old
Status: deinstall ok config-files
Version: 1.0

Package: bash
Status: install ok installed
Source: bash (5.2.15-2)
Version: 5.2.15-2+b2
`

func TestParseDpkgStatus(t *testing.T) {
	pkgs := ParseDpkgStatus(dpkgStatus)
	if len(pkgs) != 3 {
		t.Fatalf("got %d packages: %+v", len(pkgs), pkgs)
	}
	if pkgs[0].SourceName != "openssl" || pkgs[0].SourceVersion != "3.0.13-1~deb12u1" {
		t.Errorf("libssl3 source = %s %s", pkgs[0].SourceName, pkgs[0].SourceVersion)
	}
	if pkgs[2].SourceName != "bash" || pkgs[2].SourceVersion != "5.2.15-2" || pkgs[2].Version != "5.2.15-2+b2" {
		t.Errorf("bash = %+v", pkgs[2])
	}
}

func TestParseApkInstalled(t *testing.T) {
	data := "C:Q1abc=\nP:musl\nV:1.2.5-r0\nA:x86_64\no:musl\nF:lib\nR:ld-musl-x86_64.so.1\nR:libc.musl-x86_64.so.1\n\nP:libcrypto3\nV:3.3.2-r0\no:openssl\nF:usr/lib\nR:libcrypto.so.3\n"
	pkgs, owners := ParseApkInstalled(data)
	if len(pkgs) != 2 || pkgs[1].SourceName != "openssl" {
		t.Fatalf("pkgs = %+v", pkgs)
	}
	if owners["/usr/lib/libcrypto.so.3"] != "libcrypto3" || owners["/lib/ld-musl-x86_64.so.1"] != "musl" {
		t.Errorf("owners = %v", owners)
	}
}

func TestParsePacman(t *testing.T) {
	p := ParsePacmanDesc("%NAME%\nopenssl\n\n%VERSION%\n3.4.0-1\n\n%BASE%\nopenssl\n\n%ARCH%\nx86_64\n")
	if p.Name != "openssl" || p.Version != "3.4.0-1" || p.Arch != "x86_64" {
		t.Fatalf("got %+v", p)
	}
	files := ParsePacmanFiles("%FILES%\nusr/\nusr/bin/\nusr/bin/openssl\n\n%BACKUP%\netc/ssl/openssl.cnf\tabc\n")
	if len(files) != 1 || files[0] != "/usr/bin/openssl" {
		t.Fatalf("files = %v", files)
	}
}

func TestParseRPMQuery(t *testing.T) {
	out := "openssl-libs\t1\t3.0.7\t27.el9\tx86_64\topenssl-3.0.7-27.el9.src.rpm\n" +
		"gpg-pubkey\t0\tabc\tdef\t(none)\t(none)\n" +
		"bash\t0\t5.1.8\t9.el9\tx86_64\tbash-5.1.8-9.el9.src.rpm\n"
	pkgs := ParseRPMQuery(out)
	if len(pkgs) != 2 {
		t.Fatalf("got %+v", pkgs)
	}
	if pkgs[0].Version != "1:3.0.7-27.el9" || pkgs[0].SourceName != "openssl" {
		t.Errorf("openssl-libs = %+v", pkgs[0])
	}
	if pkgs[1].Version != "5.1.8-9.el9" {
		t.Errorf("bash = %+v", pkgs[1])
	}
}

func TestEcosystem(t *testing.T) {
	cases := map[string]host.OS{
		"Debian:12":                          {ID: "debian", VersionID: "12"},
		"Ubuntu:24.04:LTS":                   {ID: "ubuntu", VersionID: "24.04"},
		"Ubuntu:24.10":                       {ID: "ubuntu", VersionID: "24.10"},
		"Alpine:v3.20":                       {ID: "alpine", VersionID: "3.20.3"},
		"Rocky Linux:9":                      {ID: "rocky", VersionID: "9.4"},
		"AlmaLinux:9":                        {ID: "almalinux", VersionID: "9.4"},
		"Red Hat:enterprise_linux:9::baseos": {ID: "rhel", VersionID: "9.4"},
		"":                                   {ID: "arch"},
	}
	for want, o := range cases {
		if got := Ecosystem(o); got != want {
			t.Errorf("Ecosystem(%+v) = %q, want %q", o, got, want)
		}
	}
	if v := EcosystemVariants("Red Hat:enterprise_linux:9::baseos"); len(v) != 2 {
		t.Errorf("variants = %v", v)
	}
}

func write(t *testing.T, root, p, data string) {
	t.Helper()
	full := filepath.Join(root, p)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
}

func testEnv(t *testing.T, root string, o host.OS) *scan.Env {
	cfg := config.Default()
	cfg.Filesystem.Paths = []string{"/srv"}
	return &scan.Env{Config: cfg, FS: sysx.FS{Root: root}, Run: sysx.NewFake(), Host: host.Info{OS: o}}
}

func TestOSPackagesAndOwnersDpkg(t *testing.T) {
	root := t.TempDir()
	write(t, root, "var/lib/dpkg/status", dpkgStatus)
	write(t, root, "var/lib/dpkg/info/libssl3:amd64.list", "/.\n/usr\n/usr/lib/x86_64-linux-gnu/libssl.so.3\n")
	write(t, root, "var/lib/dpkg/info/bash.list", "/bin/bash\n")
	env := testEnv(t, root, host.OS{ID: "debian", VersionID: "12"})
	pkgs, err := OSPackages(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	if len(pkgs) != 3 || pkgs[0].Ecosystem != "Debian:12" {
		t.Fatalf("pkgs = %+v", pkgs)
	}
	own, err := FileOwners(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	if p, ok := own.Owner("/usr/lib/x86_64-linux-gnu/libssl.so.3"); !ok || p != "libssl3" {
		t.Errorf("owner libssl = %q %v", p, ok)
	}
	if p, ok := own.Owner("/usr/bin/bash"); !ok || p != "bash" {
		t.Errorf("usrmerge owner bash = %q %v", p, ok)
	}
}

func TestOSPackagesRPM(t *testing.T) {
	root := t.TempDir()
	env := testEnv(t, root, host.OS{ID: "rocky", VersionID: "9.4"})
	fake := sysx.NewFake()
	fake.Set("rpm -qa --queryformat "+rpmQueryFormat, "bash\t0\t5.1.8\t9.el9\tx86_64\tbash-5.1.8-9.el9.src.rpm\n")
	env.Run = fake
	pkgs, err := OSPackages(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	if len(pkgs) != 1 || pkgs[0].Ecosystem != "Rocky Linux:9" {
		t.Fatalf("pkgs = %+v", pkgs)
	}
}

func TestAppDependencies(t *testing.T) {
	root := t.TempDir()
	write(t, root, "srv/goapp/go.mod", "module x\n\ngo 1.22\n\nrequire (\n\tgolang.org/x/net v0.20.0\n\tgithub.com/a/b v1.0.0 // indirect\n)\n\nrequire github.com/c/d v2.1.0+incompatible\n")
	write(t, root, "srv/goapp/go.sum", "golang.org/x/net v0.19.0 h1:x\n")
	write(t, root, "srv/gosum/go.sum", "github.com/x/y v1.0.0 h1:a\ngithub.com/x/y v1.0.0/go.mod h1:b\ngithub.com/x/y v1.2.0 h1:c\n")
	lock := map[string]any{
		"lockfileVersion": 3,
		"packages": map[string]map[string]any{
			"":                               {"name": "app"},
			"node_modules/lodash":            {"version": "4.17.20"},
			"node_modules/a/node_modules/ms": {"version": "2.0.0"},
			"node_modules/local":             {"link": true},
		},
	}
	lb, _ := json.Marshal(lock)
	write(t, root, "srv/web/package-lock.json", string(lb))
	write(t, root, "srv/web/node_modules/x/package-lock.json", "{}")
	write(t, root, "srv/py/requirements.txt", "# comment\nDjango==4.2.1\nrequests[socks]==2.31.0 ; python_version > '3'\nflask>=2\n-r other.txt\n")
	write(t, root, "srv/rs/Cargo.lock", "[[package]]\nname = \"app\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.190\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n")
	env := testEnv(t, root, host.OS{ID: "debian", VersionID: "12"})
	deps, err := AppDependencies(context.Background(), env)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, d := range deps {
		got[d.Ecosystem+"/"+d.Name] = d.Version
	}
	want := map[string]string{
		"Go/golang.org/x/net": "v0.20.0",
		"Go/github.com/a/b":   "v1.0.0",
		"Go/github.com/c/d":   "v2.1.0+incompatible",
		"Go/github.com/x/y":   "v1.2.0",
		"npm/lodash":          "4.17.20",
		"npm/ms":              "2.0.0",
		"PyPI/django":         "4.2.1",
		"PyPI/requests":       "2.31.0",
		"crates.io/serde":     "1.0.190",
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s = %q, want %q", k, got[k], v)
		}
	}
	if len(got) != len(want) {
		t.Errorf("got %d deps, want %d: %v", len(got), len(want), got)
	}
}

func tarOf(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for name, data := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(data)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(data)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestReadImageArchive(t *testing.T) {
	pad := string(bytes.Repeat([]byte("x"), 2048))
	layer1 := tarOf(t, map[string]string{
		"etc/os-release":        "ID=alpine\nVERSION_ID=3.20.3\n",
		"lib/apk/db/installed":  "P:musl\nV:1.2.5-r0\no:musl\n",
		"app/package-lock.json": `{"lockfileVersion":3,"packages":{"node_modules/old":{"version":"1.0.0"}}}`,
		"pad":                   pad,
	})
	layer2 := tarOf(t, map[string]string{
		"lib/apk/db/installed":      "P:musl\nV:1.2.5-r1\no:musl\n\nP:libcrypto3\nV:3.3.2-r0\no:openssl\n",
		"app/.wh.package-lock.json": "",
		"pad":                       pad,
	})
	manifest := `[{"Config":"cfg.json","RepoTags":["x:1"],"Layers":["l1/layer.tar","l2/layer.tar"]}]`
	// write layer 2 first to make sure manifest order wins
	outer := tarOf(t, map[string]string{
		"l2/layer.tar":  string(layer2),
		"l1/layer.tar":  string(layer1),
		"manifest.json": manifest,
		"cfg.json":      `{"os":"linux"}`,
	})
	files, err := ReadImageArchive(bytes.NewReader(outer))
	if err != nil {
		t.Fatal(err)
	}
	inv := InventoryFromFiles(files)
	if inv.Distro != "alpine 3.20.3" || len(inv.Packages) != 2 {
		t.Fatalf("inv = %+v", inv)
	}
	if inv.Packages[0].Version != "1.2.5-r1" || inv.Packages[0].Ecosystem != "Alpine:v3.20" {
		t.Errorf("musl = %+v", inv.Packages[0])
	}
	if len(inv.Dependencies) != 0 {
		t.Errorf("whiteout ignored: %+v", inv.Dependencies)
	}
}

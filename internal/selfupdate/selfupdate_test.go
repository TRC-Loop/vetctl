// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package selfupdate

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/blake2b"

	"github.com/TRC-Loop/vetctl/internal/minisign"
)

func TestCompare(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"0.1.0", "0.2.0", -1},
		{"v1.10.0", "1.9.9", 1},
		{"1.0.0", "1.0", 0},
		{"1.0.0-rc1", "1.0.0", -1},
		{"1.0.0", "1.0.0-rc1", 1},
		{"1.0.0-rc1", "1.0.0-rc2", -1},
	}
	for _, c := range cases {
		if got := Compare(c.a, c.b); got != c.want {
			t.Errorf("Compare(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestVersionFromComment(t *testing.T) {
	for c, want := range map[string]string{
		"vetctl v0.2.0 linux/amd64":             "0.2.0",
		"timestamp:123 version:1.4.0 file:x":    "1.4.0",
		"timestamp:123 file:vetctl_linux_amd64": "",
	} {
		if got := VersionFromComment(c); got != want {
			t.Errorf("%q: got %q, want %q", c, got, want)
		}
	}
}

func TestAssetName(t *testing.T) {
	if got := AssetName("linux", "arm"); got != "vetctl_linux_armv7" {
		t.Errorf("got %s", got)
	}
}

func TestFetchAndInstall(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	id := []byte{9, 9, 9, 9, 9, 9, 9, 9}
	bin := []byte("#!/bin/sh\necho new\n")
	h := blake2b.Sum512(bin)
	s := ed25519.Sign(priv, h[:])
	trusted := "vetctl v9.9.9 linux/amd64"
	g := ed25519.Sign(priv, append(append([]byte{}, s...), trusted...))
	sigFile := "untrusted comment: x\n" + base64.StdEncoding.EncodeToString(append(append([]byte("ED"), id...), s...)) +
		"\ntrusted comment: " + trusted + "\n" + base64.StdEncoding.EncodeToString(g) + "\n"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/vetctl_linux_amd64":
			w.Write(bin)
		case "/vetctl_linux_amd64.minisig":
			w.Write([]byte(sigFile))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	pk, err := minisign.ParsePublicKey(base64.StdEncoding.EncodeToString(append(append([]byte("Ed"), id...), pub...)))
	if err != nil {
		t.Fatal(err)
	}
	rel, err := Fetch(context.Background(), srv.Client(), srv.URL, "vetctl_linux_amd64", pk)
	if err != nil {
		t.Fatal(err)
	}
	if rel.Version != "9.9.9" {
		t.Fatalf("version = %q", rel.Version)
	}

	dir := t.TempDir()
	exe := filepath.Join(dir, "vetctl")
	if err := os.WriteFile(exe, []byte("old"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := Install(exe, rel.Binary); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(exe)
	old, _ := os.ReadFile(exe + ".old")
	if string(got) != string(bin) || string(old) != "old" {
		t.Fatalf("install: got %q, old %q", got, old)
	}

	// A tampered binary must be rejected.
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/vetctl_linux_amd64" {
			w.Write([]byte("evil"))
			return
		}
		w.Write([]byte(sigFile))
	}))
	defer bad.Close()
	if _, err := Fetch(context.Background(), bad.Client(), bad.URL, "vetctl_linux_amd64", pk); err == nil {
		t.Fatal("tampered binary accepted")
	}
}

func TestKeyMissing(t *testing.T) {
	old := PublicKey
	PublicKey = ""
	defer func() { PublicKey = old }()
	if _, err := Key(""); err != ErrNoKey {
		t.Fatalf("err = %v", err)
	}
}

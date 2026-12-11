// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package surface

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/TRC-Loop/vetctl/internal/config"
	"github.com/TRC-Loop/vetctl/internal/docker"
	"github.com/TRC-Loop/vetctl/internal/finding"
	"github.com/TRC-Loop/vetctl/internal/report"
	"github.com/TRC-Loop/vetctl/internal/scan"
	"github.com/TRC-Loop/vetctl/internal/sysx"
)

const ufwOut = `Status: active
Logging: on (low)
Default: deny (incoming), allow (outgoing), disabled (routed)
New profiles: skip

To                         Action      From
--                         ------      ----
22/tcp                     ALLOW IN    Anywhere
Nginx Full                 ALLOW IN    Anywhere
6000:6002/tcp              ALLOW IN    Anywhere
22/tcp (v6)                ALLOW IN    Anywhere (v6)
`

func TestParseUFW(t *testing.T) {
	fw := ParseUFW(ufwOut)
	if !fw.Active || !fw.Known {
		t.Fatalf("fw = %+v", fw)
	}
	for _, c := range []struct {
		proto string
		port  int
		want  bool
	}{{"tcp", 22, true}, {"tcp", 443, true}, {"tcp", 6001, true}, {"tcp", 5432, false}, {"udp", 22, false}} {
		if got := fw.Allows(c.proto, c.port); got != c.want {
			t.Errorf("%s/%d: got %v", c.proto, c.port, got)
		}
	}
	if ParseUFW("Status: inactive\n").Active {
		t.Error("inactive parsed as active")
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

func proc(t *testing.T, root string, pid int, comm, exe string, inodes ...string) {
	t.Helper()
	d := filepath.Join("/proc", itoa(pid))
	write(t, root, d+"/stat", itoa(pid)+" ("+comm+") S 1 1 1 0 -1 0 0 0 0 0 1 1 0 0 20 0 1 0 1 0 0")
	write(t, root, d+"/status", "Uid:\t0\t0\t0\t0\n")
	if err := os.MkdirAll(filepath.Join(root, d, "fd"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(exe, filepath.Join(root, d, "exe")); err != nil {
		t.Fatal(err)
	}
	for i, ino := range inodes {
		if err := os.Symlink("socket:["+ino+"]", filepath.Join(root, d, "fd", itoa(i+3))); err != nil {
			t.Fatal(err)
		}
	}
}

func itoa(n int) string { return big.NewInt(int64(n)).String() }

func runModule(t *testing.T, root string, run sysx.Runner, cfg *config.Config, opts scan.Options) *report.Report {
	t.Helper()
	cfg.Docker.Socket = "/nonexistent/docker.sock"
	cfg.Surface.TLSProbe = false
	env := &scan.Env{Config: cfg, FS: sysx.FS{Root: root}, Run: run, Opts: opts, Now: time.Now}
	eng := &scan.Engine{Modules: []scan.Module{New()}}
	return eng.Run(context.Background(), env)
}

func TestPublicPorts(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/proc/net/tcp", `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1001 1 0 100 0 0 10 0
   1: 00000000:1538 00000000:0000 0A 00000000:00000000 00:00000000 00000000   112        0 1002 1 0 100 0 0 10 0
   2: 0100007F:18EB 00000000:0000 0A 00000000:00000000 00:00000000 00000000   112        0 1003 1 0 100 0 0 10 0
   3: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000   0        0 1004 1 0 100 0 0 10 0
`)
	proc(t, root, 10, "sshd", "/usr/sbin/sshd", "1001")
	proc(t, root, 20, "postgres", "/usr/lib/postgresql/16/bin/postgres", "1002")
	proc(t, root, 30, "redis-server", "/usr/bin/redis-server", "1003")
	proc(t, root, 40, "node", "/usr/bin/node", "1004")

	cfg := config.Default()
	rep := runModule(t, root, sysx.NewFake(), cfg, scan.Options{})
	sev := map[string]finding.Severity{}
	for _, f := range rep.Findings {
		sev[f.Subject] = f.Severity
	}
	if sev["tcp/5432"] != finding.High || sev["tcp/8080"] != finding.Medium || len(sev) != 2 {
		t.Fatalf("findings = %+v", rep.Findings)
	}
	var ports []string
	if !rep.GetState("surface.ports", &ports) || len(ports) != 4 || ports[0] != "tcp/22 sshd public" {
		t.Errorf("ports state = %v", ports)
	}

	// With ufw blocking 5432 and 8080 there is nothing to report.
	fake := sysx.NewFake().Set("ufw status verbose", ufwOut)
	rep = runModule(t, root, fake, config.Default(), scan.Options{})
	if len(rep.Findings) != 0 {
		t.Errorf("with ufw: %+v", rep.Findings)
	}

	// Targeted scan: only postgres.
	rep = runModule(t, root, sysx.NewFake(), config.Default(), scan.Options{Targets: []string{"postgres"}})
	if len(rep.Findings) != 1 || rep.Findings[0].Subject != "tcp/5432" {
		t.Errorf("targeted: %+v", rep.Findings)
	}
}

func TestPublishedBindings(t *testing.T) {
	var c docker.ContainerJSON
	c.NetworkSettings.Ports = map[string][]docker.PortBinding{
		"5432/tcp": {{HostIP: "0.0.0.0", HostPort: "5432"}, {HostIP: "::", HostPort: "5432"}},
		"80/tcp":   {{HostIP: "127.0.0.1", HostPort: "8080"}},
		"9000/tcp": nil,
	}
	bs := publishedBindings(c)
	if len(bs) != 3 || bs[0].hostPort != 5432 || !bs[0].public() || bs[2].public() {
		t.Fatalf("got %+v", bs)
	}
}

func TestCertFiles(t *testing.T) {
	root := t.TempDir()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7),
		Subject:      pkix.Name{CommonName: "example.org"},
		DNSNames:     []string{"example.org"},
		NotBefore:    time.Now().Add(-80 * 24 * time.Hour),
		NotAfter:     time.Now().Add(5 * 24 * time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	pemData := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	write(t, root, "/etc/letsencrypt/live/example.org/cert.pem", pemData)
	write(t, root, "/etc/letsencrypt/live/example.org/fullchain.pem", pemData)
	write(t, root, "/etc/letsencrypt/live/example.org/privkey.pem", "not a cert")
	write(t, root, "/proc/net/tcp", "header\n")
	rep := runModule(t, root, sysx.NewFake(), config.Default(), scan.Options{})
	if len(rep.Findings) != 1 || rep.Findings[0].Severity != finding.High || rep.Findings[0].Check != "tls.cert_expiry" {
		t.Fatalf("findings = %+v", rep.Findings)
	}
}

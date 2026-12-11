// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package secrets

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/TRC-Loop/vetctl/internal/config"
	"github.com/TRC-Loop/vetctl/internal/finding"
	"github.com/TRC-Loop/vetctl/internal/scan"
	"github.com/TRC-Loop/vetctl/internal/sysx"
)

func write(t *testing.T, root, p, data string, mode os.FileMode) {
	t.Helper()
	full := filepath.Join(root, p)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(data), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(full, mode); err != nil {
		t.Fatal(err)
	}
}

func sshStr(b []byte) []byte {
	out := make([]byte, 4, 4+len(b))
	binary.BigEndian.PutUint32(out, uint32(len(b)))
	return append(out, b...)
}

func opensshKey(cipher string) string {
	raw := append([]byte("openssh-key-v1\x00"), sshStr([]byte(cipher))...)
	raw = append(raw, sshStr([]byte("none"))...)
	return "-----BEGIN OPENSSH PRIVATE KEY-----\n" + base64.StdEncoding.EncodeToString(raw) + "\n-----END OPENSSH PRIVATE KEY-----\n"
}

func rsaPub(t *testing.T, bits int) string {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	e := []byte{1, 0, 1}
	blob := append(sshStr([]byte("ssh-rsa")), sshStr(e)...)
	blob = append(blob, sshStr(append([]byte{0}, k.N.Bytes()...))...)
	return "ssh-rsa " + base64.StdEncoding.EncodeToString(blob)
}

func TestClassifyPrivateKey(t *testing.T) {
	cases := map[string]KeyKind{
		opensshKey("none"):       KeyPlain,
		opensshKey("aes256-ctr"): KeyEncrypted,
		"-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nabc\n-----END RSA PRIVATE KEY-----": KeyEncrypted,
		"-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----":                                 KeyPlain,
		"-----BEGIN ENCRYPTED PRIVATE KEY-----\nabc\n-----END ENCRYPTED PRIVATE KEY-----":             KeyEncrypted,
		"-----BEGIN CERTIFICATE-----\nabc\n-----END CERTIFICATE-----":                                 NotKey,
	}
	for in, want := range cases {
		if got := ClassifyPrivateKey([]byte(in)); got != want {
			t.Errorf("%q: got %d, want %d", in[:30], got, want)
		}
	}
}

func TestParseAuthorizedKeys(t *testing.T) {
	data := `# comment
command="/usr/bin/backup --flag x",no-pty ` + rsaPub(t, 1024) + ` backup@host
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl alice
garbage line
`
	keys := ParseAuthorizedKeys("/root/.ssh/authorized_keys", data)
	if len(keys) != 2 {
		t.Fatalf("got %d keys: %+v", len(keys), keys)
	}
	if keys[0].Bits != 1024 || keys[0].Comment != "backup@host" || !strings.HasPrefix(keys[0].Options, "command=") {
		t.Errorf("rsa key: %+v", keys[0])
	}
	if keys[1].Type != "ssh-ed25519" || keys[1].Bits != 256 || !strings.HasPrefix(keys[1].Fingerprint, "SHA256:") {
		t.Errorf("ed25519 key: %+v", keys[1])
	}
}

func TestScanHistoryMasks(t *testing.T) {
	ps, _ := compilePatterns([]string{`internal-[0-9]{6}`})
	data := "ls\nexport AWS_ACCESS_KEY_ID=AKIAABCDEFGHIJKLMNOP\nmysql -u root --password=hunter2secret\necho internal-123456\n"
	hits := ScanHistory(data, ps)
	names := map[string]historyHit{}
	for _, h := range hits {
		names[h.Pattern.Name] = h
	}
	aws, ok := names["AWS access key"]
	if !ok || aws.Lines[0] != 2 || strings.Contains(aws.Sample, "MNOP") {
		t.Errorf("aws hit: %+v", aws)
	}
	if _, ok := names["password argument"]; !ok {
		t.Error("password argument not found")
	}
	if _, ok := names["custom pattern internal-[0-9]{6}"]; !ok {
		t.Error("custom pattern not found")
	}
}

func TestModule(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/etc/passwd", "root:x:0:0::/root:/bin/bash\nalice:x:1000:1000::/home/alice:/bin/bash\n", 0o644)
	write(t, root, "/srv/app/.env", "DB_PASSWORD=x\n", 0o644)
	write(t, root, "/srv/app/.env.example", "DB_PASSWORD=\n", 0o644)
	write(t, root, "/srv/app/tls.key", "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----\n", 0o644)
	write(t, root, "/srv/app/ca.pem", "-----BEGIN CERTIFICATE-----\nabc\n-----END CERTIFICATE-----\n", 0o644)
	write(t, root, "/home/alice/.ssh/id_ed25519", opensshKey("none"), 0o600)
	write(t, root, "/home/alice/.ssh/id_rsa", opensshKey("aes256-ctr"), 0o600)
	write(t, root, "/home/alice/.ssh/authorized_keys", rsaPub(t, 1024)+" old\n", 0o666)
	write(t, root, "/root/.bash_history", "curl -H 'Authorization: Bearer abcdefghijklmnopqrstuvwxyz' https://x\n", 0o600)

	cfg := config.Default()
	cfg.Filesystem.Paths = []string{"/srv", "/home", "/root"}
	cfg.Rules.Dir = ""
	env := &scan.Env{Config: cfg, FS: sysx.FS{Root: root}, Run: sysx.NewFake()}
	rep := (&scan.Engine{Modules: []scan.Module{New()}}).Run(context.Background(), env)

	got := map[string]finding.Finding{}
	for _, f := range rep.Findings {
		got[f.Check+" "+f.Subject] = f
	}
	want := map[string]finding.Severity{
		"secrets.readable /srv/app/.env":                                finding.High,
		"secrets.readable /srv/app/tls.key":                             finding.Critical,
		"ssh.key_passphrase /home/alice/.ssh/id_ed25519":                finding.Medium,
		"ssh.authorized_keys_writable /home/alice/.ssh/authorized_keys": finding.Critical,
		"secrets.history /root/.bash_history:bearer token":              finding.Medium,
	}
	for k, sev := range want {
		f, ok := got[k]
		if !ok {
			t.Errorf("missing %s", k)
			continue
		}
		if f.Severity != sev {
			t.Errorf("%s: severity %s, want %s", k, f.Severity, sev)
		}
	}
	for k := range got {
		if strings.Contains(k, ".env.example") || strings.Contains(k, "ca.pem") || strings.Contains(k, "id_rsa ") {
			t.Errorf("unexpected finding %s", k)
		}
	}
	weak := 0
	for _, f := range rep.Findings {
		if f.Check == "ssh.weak_authorized_key" {
			weak++
		}
	}
	if weak != 1 {
		t.Errorf("weak keys = %d, want 1", weak)
	}
	var inv []AuthorizedKey
	if !rep.GetState("secrets.authorized_keys", &inv) || len(inv) != 1 {
		t.Errorf("authorized_keys state = %+v", inv)
	}
	for _, f := range rep.Findings {
		if strings.Contains(f.Detail, "abcdefghijklmnopqrstuvwxyz") {
			t.Errorf("secret leaked into finding: %s", f.Detail)
		}
	}
}

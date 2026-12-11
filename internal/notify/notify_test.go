// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package notify

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/TRC-Loop/vetctl/internal/config"
	"github.com/TRC-Loop/vetctl/internal/finding"
	"github.com/TRC-Loop/vetctl/internal/host"
	"github.com/TRC-Loop/vetctl/internal/report"
)

func mkReport(fs ...finding.Finding) *report.Report {
	r := &report.Report{Schema: 1, ID: "now", Host: host.Info{Hostname: "web1"}}
	for _, f := range fs {
		f.EnsureID()
		r.Findings = append(r.Findings, f)
	}
	return r
}

func fnd(module, check, title string, sev finding.Severity) finding.Finding {
	return finding.Finding{Module: module, Check: check, Subject: title, Title: title, Severity: sev}
}

func TestBuildScanMessagesNewOnly(t *testing.T) {
	cfg := config.Default()
	old := fnd("config", "sshd", "sshd: PasswordAuthentication yes", finding.High)
	prev := mkReport(old)
	prev.Finalize(nil)
	cur := mkReport(old,
		fnd("surface", "docker", "docker: port 5432 published", finding.Critical),
		fnd("vulns", "pkg", "curl: CVE-1", finding.Low))
	cur.Finalize(prev)

	msgs := BuildScanMessages(cfg, cur, prev)
	if len(msgs) != 1 {
		t.Fatalf("got %d messages", len(msgs))
	}
	m := msgs[0]
	if !strings.Contains(m.Title, "1 new finding on web1") || m.Severity != finding.Critical {
		t.Errorf("title %q sev %v", m.Title, m.Severity)
	}
	if strings.Contains(m.Body, "PasswordAuthentication") || strings.Contains(m.Body, "curl") {
		t.Errorf("old or below threshold finding notified:\n%s", m.Body)
	}
	if !strings.Contains(m.Body, "CRITICAL surface docker: port 5432 published") {
		t.Errorf("body:\n%s", m.Body)
	}

	// Unchanged rescan: nothing to send.
	again := mkReport(cur.Findings...)
	again.Finalize(cur)
	if msgs := BuildScanMessages(cfg, again, cur); msgs != nil {
		t.Errorf("expected no messages, got %+v", msgs)
	}

	// Accepted findings are not sent.
	acc := fnd("ops", "x", "accepted thing", finding.Critical)
	acc.Accepted = &finding.Acceptance{Reason: "ok"}
	r := mkReport(acc)
	r.Finalize(nil)
	if msgs := BuildScanMessages(cfg, r, nil); msgs != nil {
		t.Errorf("accepted finding notified")
	}
}

func TestBuildScanMessagesPerFindingAndResolved(t *testing.T) {
	cfg := config.Default()
	cfg.Notify.Grouping = "finding"
	cfg.Notify.OnResolved = true
	a := fnd("config", "a", "A", finding.High)
	b := fnd("config", "b", "B", finding.High)
	prev := mkReport(a)
	prev.Finalize(nil)
	cur := mkReport(b)
	cur.Finalize(prev)
	msgs := BuildScanMessages(cfg, cur, prev)
	if len(msgs) != 2 {
		t.Fatalf("got %d messages: %+v", len(msgs), msgs)
	}
	if !strings.HasPrefix(msgs[0].Title, "HIGH web1: B") || !strings.Contains(msgs[1].Title, "1 resolved") {
		t.Errorf("titles %q / %q", msgs[0].Title, msgs[1].Title)
	}
}

func TestTopFindings(t *testing.T) {
	var fs []finding.Finding
	for i := range 3 {
		fs = append(fs, fnd("m", "c", "crit"+strconv.Itoa(i), finding.Critical))
	}
	for i := range 5 {
		fs = append(fs, fnd("m", "h", "high"+strconv.Itoa(i), finding.High))
	}
	if got := TopFindings(fs, 2); len(got) != 5 {
		t.Errorf("got %d", len(got))
	}
}

func TestNtfyMatrixPushover(t *testing.T) {
	var mu sync.Mutex
	got := map[string]*http.Request{}
	bodies := map[string]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		key := r.Method + " " + strings.SplitN(r.URL.Path, "/send/", 2)[0]
		got[key] = r
		bodies[key] = string(b)
		mu.Unlock()
		w.Write([]byte("{}"))
	}))
	defer srv.Close()
	old := pushoverURL
	pushoverURL = srv.URL + "/pushover"
	defer func() { pushoverURL = old }()

	t.Setenv("VETCTL_TEST_TOKEN", "s3cret")
	cfg := config.Default()
	cfg.Notify.Ntfy = []config.Ntfy{{URL: srv.URL, Topic: "alerts", Token: "env:VETCTL_TEST_TOKEN"}}
	cfg.Notify.Matrix = []config.Matrix{{Homeserver: srv.URL, AccessToken: "mtok", RoomID: "!room:example.org"}}
	cfg.Notify.Pushover = []config.Pushover{{Token: "ptok", User: "puser"}}
	f := fnd("config", "sshd", "sshd: PasswordAuthentication yes", finding.Critical)
	f.EnsureID()
	if err := Event(context.Background(), cfg, "web1", f, srv.Client()); err != nil {
		t.Fatal(err)
	}
	n := got["POST /alerts"]
	if n == nil || n.Header.Get("Priority") != "5" || n.Header.Get("Authorization") != "Bearer s3cret" {
		t.Fatalf("ntfy request: %+v", n)
	}
	if !strings.Contains(bodies["POST /alerts"], "vetctl show "+f.ID) {
		t.Errorf("ntfy body %q", bodies["POST /alerts"])
	}
	m := got["PUT /_matrix/client/v3/rooms/!room:example.org"]
	if m == nil || m.Header.Get("Authorization") != "Bearer mtok" || !strings.Contains(bodies["PUT /_matrix/client/v3/rooms/!room:example.org"], `"msgtype":"m.text"`) {
		t.Fatalf("matrix request missing: %v", got)
	}
	p := bodies["POST /pushover"]
	if !strings.Contains(p, "token=ptok") || !strings.Contains(p, "priority=1") {
		t.Errorf("pushover body %q", p)
	}
	// Below threshold: nothing sent.
	got = map[string]*http.Request{}
	low := fnd("x", "y", "z", finding.Low)
	if err := Event(context.Background(), cfg, "web1", low, srv.Client()); err != nil || len(got) != 0 {
		t.Errorf("low event sent: %v %v", err, got)
	}
}

func TestNtfyErrorStatus(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "forbidden topic", http.StatusForbidden)
	}))
	defer srv.Close()
	cfg := config.Default()
	cfg.Notify.Ntfy = []config.Ntfy{{URL: srv.URL, Topic: "t"}}
	err := Failure(context.Background(), cfg, "web1", io.EOF, srv.Client())
	if err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("err = %v", err)
	}
}

// fakeSMTP accepts one plain SMTP session and returns the DATA payload.
func fakeSMTP(t *testing.T) (addr string, data chan string) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	data = make(chan string, 1)
	go func() {
		defer ln.Close()
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		rd := bufio.NewReader(c)
		w := func(s string) { c.Write([]byte(s + "\r\n")) }
		w("220 fake ESMTP")
		var msg strings.Builder
		inData := false
		for {
			line, err := rd.ReadString('\n')
			if err != nil {
				return
			}
			if inData {
				if line == ".\r\n" {
					inData = false
					data <- msg.String()
					w("250 queued")
					continue
				}
				msg.WriteString(line)
				continue
			}
			cmd := strings.ToUpper(strings.TrimSpace(line))
			switch {
			case strings.HasPrefix(cmd, "EHLO"), strings.HasPrefix(cmd, "HELO"):
				w("250 fake")
			case strings.HasPrefix(cmd, "MAIL"), strings.HasPrefix(cmd, "RCPT"):
				w("250 ok")
			case cmd == "DATA":
				inData = true
				w("354 go ahead")
			case cmd == "QUIT":
				w("221 bye")
				return
			default:
				w("250 ok")
			}
		}
	}()
	return ln.Addr().String(), data
}

func TestEmail(t *testing.T) {
	addr, data := fakeSMTP(t)
	h, p, _ := net.SplitHostPort(addr)
	port, _ := strconv.Atoi(p)
	cfg := config.Default()
	cfg.Notify.Email = []config.Email{{Host: h, Port: port, TLS: "none", From: "vetctl <vetctl@example.org>", To: []string{"ops@example.org"}}}
	f := fnd("disk", "smart", "/dev/sda failing", finding.Critical)
	f.EnsureID()
	if err := Event(context.Background(), cfg, "web1", f, nil); err != nil {
		t.Fatal(err)
	}
	msg := <-data
	for _, want := range []string{"Subject: CRITICAL web1: /dev/sda failing", "Message-ID: <", "Date: ", "To: ops@example.org", "vetctl show " + f.ID} {
		if !strings.Contains(msg, want) {
			t.Errorf("missing %q in:\n%s", want, msg)
		}
	}
}

func TestResolveSecret(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "tok")
	os.WriteFile(p, []byte("abc\n"), 0o600)
	if v, err := resolveSecret("file:" + p); err != nil || v != "abc" {
		t.Errorf("file: %q %v", v, err)
	}
	if _, err := resolveSecret("env:VETCTL_DEFINITELY_UNSET"); err == nil {
		t.Error("expected error for unset env")
	}
	if v, _ := resolveSecret("plain"); v != "plain" {
		t.Error("literal changed")
	}
}

func TestPrometheus(t *testing.T) {
	dir := t.TempDir()
	r := mkReport(fnd("config", "a", "A", finding.High), fnd("disk", "b", "B", finding.Low))
	r.Modules = []report.Module{{Name: "config"}, {Name: "disk"}, {Name: "ops"}}
	r.DurationMS = 3400
	r.Finalize(nil)
	if err := Prometheus(config.Prometheus{Enabled: true, TextfileDir: dir}, r); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(filepath.Join(dir, "vetctl.prom"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	for _, want := range []string{
		`vetctl_findings{host="web1",severity="high"} 1`,
		`vetctl_module_findings{host="web1",module="ops"} 0`,
		`vetctl_scan_duration_seconds{host="web1"} 3.400`,
		"# TYPE vetctl_findings gauge",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q in:\n%s", want, s)
		}
	}
	if err := Prometheus(config.Prometheus{Enabled: false, TextfileDir: "/nonexistent"}, r); err != nil {
		t.Errorf("disabled should be a no-op: %v", err)
	}
}

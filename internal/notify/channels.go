// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package notify

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"mime"
	"net"
	"net/http"
	"net/smtp"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/TRC-Loop/vetctl/internal/config"
	"github.com/TRC-Loop/vetctl/internal/finding"
)

// pushoverURL is a variable so tests can point it at a local server.
var pushoverURL = "https://api.pushover.net/1/messages.json"

// resolveSecret expands "env:NAME" and "file:/path" values so secrets do
// not have to be written into the config file. Other values are literal.
func resolveSecret(v string) (string, error) {
	switch {
	case strings.HasPrefix(v, "env:"):
		name := strings.TrimPrefix(v, "env:")
		val, ok := os.LookupEnv(name)
		if !ok {
			return "", fmt.Errorf("environment variable %s is not set", name)
		}
		return val, nil
	case strings.HasPrefix(v, "file:"):
		b, err := os.ReadFile(strings.TrimPrefix(v, "file:"))
		if err != nil {
			return "", err
		}
		return strings.TrimSpace(string(b)), nil
	}
	return v, nil
}

func checkResponse(resp *http.Response) error {
	defer resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		return nil
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
}

func ntfyPriority(s finding.Severity) string {
	switch s {
	case finding.Critical:
		return "5"
	case finding.High:
		return "4"
	}
	return "3"
}

func sendNtfy(ctx context.Context, client *http.Client, t config.Ntfy, m Message) error {
	base := strings.TrimRight(t.URL, "/")
	if base == "" {
		base = "https://ntfy.sh"
	}
	if t.Topic == "" {
		return fmt.Errorf("topic is empty")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base+"/"+url.PathEscape(t.Topic), strings.NewReader(m.Body))
	if err != nil {
		return err
	}
	req.Header.Set("Title", mime.QEncoding.Encode("utf-8", m.Title))
	req.Header.Set("Priority", ntfyPriority(m.Severity))
	if len(m.Tags) > 0 {
		req.Header.Set("Tags", strings.Join(m.Tags, ","))
	}
	switch {
	case t.Token != "":
		tok, err := resolveSecret(t.Token)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+tok)
	case t.Username != "":
		pw, err := resolveSecret(t.Password)
		if err != nil {
			return err
		}
		req.SetBasicAuth(t.Username, pw)
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	return checkResponse(resp)
}

func sendMatrix(ctx context.Context, client *http.Client, t config.Matrix, m Message) error {
	if t.Homeserver == "" || t.RoomID == "" {
		return fmt.Errorf("homeserver and room_id are required")
	}
	tok, err := resolveSecret(t.AccessToken)
	if err != nil {
		return err
	}
	txn := "vetctl-" + strconv.FormatInt(time.Now().UnixNano(), 36) + "-" + randHex(4)
	u := strings.TrimRight(t.Homeserver, "/") + "/_matrix/client/v3/rooms/" + url.PathEscape(t.RoomID) +
		"/send/m.room.message/" + url.PathEscape(txn)
	formatted := "<strong>" + html.EscapeString(m.Title) + "</strong><br>" +
		strings.ReplaceAll(html.EscapeString(m.Body), "\n", "<br>")
	payload, _ := json.Marshal(map[string]string{
		"msgtype":        "m.text",
		"body":           m.Title + "\n\n" + m.Body,
		"format":         "org.matrix.custom.html",
		"formatted_body": formatted,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, u, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	return checkResponse(resp)
}

func pushoverPriority(s finding.Severity) string {
	switch s {
	case finding.Critical:
		return "1"
	case finding.High:
		return "0"
	}
	return "-1"
}

func sendPushover(ctx context.Context, client *http.Client, t config.Pushover, m Message) error {
	tok, err := resolveSecret(t.Token)
	if err != nil {
		return err
	}
	user, err := resolveSecret(t.User)
	if err != nil {
		return err
	}
	body := m.Body
	if len(body) > 1024 { // Pushover message limit
		body = body[:1000] + "\n..."
	}
	title := m.Title
	if len(title) > 250 {
		title = title[:250]
	}
	form := url.Values{
		"token":    {tok},
		"user":     {user},
		"title":    {title},
		"message":  {body},
		"priority": {pushoverPriority(m.Severity)},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, pushoverURL, strings.NewReader(form.Encode()))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	return checkResponse(resp)
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// buildEmail renders the RFC 5322 message.
func buildEmail(t config.Email, m Message, now time.Time) []byte {
	host := "localhost"
	if at := strings.LastIndex(t.From, "@"); at >= 0 {
		host = strings.Trim(t.From[at+1:], "> ")
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, "From: %s\r\n", t.From)
	fmt.Fprintf(&b, "To: %s\r\n", strings.Join(t.To, ", "))
	fmt.Fprintf(&b, "Subject: %s\r\n", mime.QEncoding.Encode("utf-8", m.Title))
	fmt.Fprintf(&b, "Date: %s\r\n", now.Format(time.RFC1123Z))
	fmt.Fprintf(&b, "Message-ID: <%d.%s@%s>\r\n", now.UnixNano(), randHex(6), host)
	b.WriteString("MIME-Version: 1.0\r\n")
	b.WriteString("Content-Type: text/plain; charset=utf-8\r\n")
	b.WriteString("Content-Transfer-Encoding: 8bit\r\n")
	b.WriteString("X-Mailer: vetctl\r\n\r\n")
	// net/smtp's data writer handles dot stuffing.
	for l := range strings.SplitSeq(m.Body, "\n") {
		b.WriteString(l + "\r\n")
	}
	return b.Bytes()
}

func sendEmail(ctx context.Context, t config.Email, m Message) error {
	if t.Host == "" || t.From == "" || len(t.To) == 0 {
		return fmt.Errorf("host, from and to are required")
	}
	mode := t.TLS
	if mode == "" {
		mode = "starttls"
	}
	port := t.Port
	if port == 0 {
		switch mode {
		case "tls":
			port = 465
		case "none":
			port = 25
		default:
			port = 587
		}
	}
	addr := net.JoinHostPort(t.Host, strconv.Itoa(port))
	dialer := &net.Dialer{Timeout: 30 * time.Second}
	tlsCfg := &tls.Config{ServerName: t.Host, MinVersion: tls.VersionTLS12}

	var conn net.Conn
	var err error
	if mode == "tls" {
		conn, err = tls.DialWithDialer(dialer, "tcp", addr, tlsCfg)
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(2 * time.Minute))
	}
	c, err := smtp.NewClient(conn, t.Host)
	if err != nil {
		conn.Close()
		return err
	}
	defer c.Close()
	if mode == "starttls" {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return fmt.Errorf("server does not offer STARTTLS (set tls = \"tls\" or \"none\")")
		}
		if err := c.StartTLS(tlsCfg); err != nil {
			return err
		}
	}
	if t.Username != "" {
		pw, err := resolveSecret(t.Password)
		if err != nil {
			return err
		}
		if err := c.Auth(smtp.PlainAuth("", t.Username, pw, t.Host)); err != nil {
			return err
		}
	}
	if err := c.Mail(addrOnly(t.From)); err != nil {
		return err
	}
	for _, to := range t.To {
		if err := c.Rcpt(addrOnly(to)); err != nil {
			return err
		}
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(buildEmail(t, m, time.Now())); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}

// addrOnly extracts "a@b" from "Name <a@b>".
func addrOnly(s string) string {
	if i := strings.LastIndex(s, "<"); i >= 0 {
		return strings.TrimSuffix(strings.TrimSpace(s[i+1:]), ">")
	}
	return strings.TrimSpace(s)
}

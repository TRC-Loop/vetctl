// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package logins

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/TRC-Loop/vetctl/internal/scan"
)

// cursor remembers where the previous scan stopped reading.
type cursor struct {
	Journal string      `json:"journal,omitempty"`
	Since   time.Time   `json:"since,omitzero"` // end of the previous read window
	AuthLog *fileCursor `json:"auth_log,omitempty"`
	Wtmp    *fileCursor `json:"wtmp,omitempty"`
}

// fileCursor is a read position in a log file, tied to its inode so that
// rotation is noticed.
type fileCursor struct {
	Path   string `json:"path"`
	Inode  uint64 `json:"inode"`
	Offset int64  `json:"offset"`
}

// maxRead caps how much of one log file is read per scan.
const maxRead = 256 << 20

var authLogs = []string{"/var/log/auth.log", "/var/log/secure", "/var/log/messages"}

// collector gathers events from the configured sources.
type collector struct {
	env   *scan.Env
	prev  cursor
	first bool
	since time.Time // events before this are ignored
	now   time.Time
	next  cursor
	used  []string
}

func (c *collector) sources() []string {
	src := c.env.Config.Logins.Sources
	if len(src) == 0 || slices.Contains(src, "auto") {
		var out []string
		if _, ok := c.env.Run.LookPath("journalctl"); ok && c.env.Host.Systemd {
			out = append(out, "journald")
		} else if c.authLogPath() != "" {
			out = append(out, "authlog")
		} else {
			out = append(out, "wtmp")
		}
		return out
	}
	return src
}

func (c *collector) authLogPath() string {
	for _, p := range authLogs {
		if st, err := c.env.FS.Stat(p); err == nil && st.Mode().IsRegular() {
			return p
		}
	}
	return ""
}

// collect reads every source and returns the events in time order.
func (c *collector) collect(ctx context.Context) ([]event, []error) {
	c.next = cursor{Since: c.now, Journal: c.prev.Journal, AuthLog: c.prev.AuthLog, Wtmp: c.prev.Wtmp}
	var events []event
	var errs []error
	for _, s := range c.sources() {
		var evs []event
		var err error
		switch s {
		case "journald":
			evs, err = c.journald(ctx)
		case "authlog":
			evs, err = c.authLog()
		case "wtmp":
			evs, err = c.wtmp()
		default:
			err = fmt.Errorf("unknown login source %q (want auto, journald, authlog or wtmp)", s)
		}
		if err != nil {
			errs = append(errs, err)
			continue
		}
		c.used = append(c.used, s)
		events = append(events, evs...)
	}
	var keep []event
	for _, e := range events {
		if !e.Time.Before(c.since) && !e.Time.After(c.now.Add(time.Minute)) {
			keep = append(keep, e)
		}
	}
	slices.SortStableFunc(keep, func(a, b event) int { return a.Time.Compare(b.Time) })
	return keep, errs
}

// journalArgs builds the journalctl command line.
func journalArgs(after string, since time.Time) []string {
	args := []string{"-o", "json", "--no-pager", "-q"}
	if after != "" {
		args = append(args, "--after-cursor="+after)
	} else {
		args = append(args, "--since=@"+strconv.FormatInt(since.Unix(), 10))
	}
	return append(args, "_COMM=sshd", "_COMM=sshd-session", "_COMM=sudo", "_COMM=su")
}

func (c *collector) journald(ctx context.Context) ([]event, error) {
	after := ""
	if !c.first {
		after = c.prev.Journal
	}
	res, err := c.env.Run.Run(ctx, "journalctl", journalArgs(after, c.since)...)
	if err == nil && res.ExitCode != 0 && after != "" {
		// The cursor may point into a vacuumed journal: fall back to time.
		res, err = c.env.Run.Run(ctx, "journalctl", journalArgs("", c.since)...)
	}
	if err != nil {
		return nil, fmt.Errorf("journalctl: %w", err)
	}
	if res.ExitCode != 0 {
		return nil, fmt.Errorf("journalctl exited %d: %s", res.ExitCode, strings.TrimSpace(string(res.Stderr)))
	}
	var out []event
	sc := bufio.NewScanner(bytes.NewReader(res.Stdout))
	sc.Buffer(make([]byte, 64*1024), 4<<20)
	for sc.Scan() {
		var e struct {
			Message  any    `json:"MESSAGE"`
			Realtime string `json:"__REALTIME_TIMESTAMP"`
			Comm     string `json:"_COMM"`
			Ident    string `json:"SYSLOG_IDENTIFIER"`
			Cursor   string `json:"__CURSOR"`
		}
		if json.Unmarshal(sc.Bytes(), &e) != nil {
			continue
		}
		if e.Cursor != "" {
			c.next.Journal = e.Cursor
		}
		msg, ok := e.Message.(string)
		if !ok {
			continue // binary messages are arrays of bytes
		}
		us, err := strconv.ParseInt(e.Realtime, 10, 64)
		if err != nil {
			continue
		}
		prog := e.Comm
		if prog == "" {
			prog = e.Ident
		}
		if ev, ok := parseMessage(prog, msg, time.UnixMicro(us)); ok {
			ev.Source = "journald"
			out = append(out, ev)
		}
	}
	return out, sc.Err()
}

func inode(fi os.FileInfo) uint64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return uint64(st.Ino)
	}
	return 0
}

// readFrom reads a host file from offset (capped at maxRead).
func (c *collector) readFrom(path string, offset int64) ([]byte, int64, error) {
	f, err := c.env.FS.Open(path)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, 0, err
	}
	if offset > st.Size() || offset < 0 {
		offset = 0
	}
	if st.Size()-offset > maxRead {
		offset = st.Size() - maxRead
	}
	if _, err := f.Seek(offset, io.SeekStart); err != nil {
		return nil, 0, err
	}
	b, err := io.ReadAll(io.LimitReader(f, maxRead))
	return b, offset + int64(len(b)), err
}

// authLog reads new lines of auth.log (or secure/messages), following a
// rotation to the ".1" file when the remembered inode moved there.
func (c *collector) authLog() ([]event, error) {
	path := c.authLogPath()
	if path == "" {
		return nil, fmt.Errorf("no auth log found (%s)", strings.Join(authLogs, ", "))
	}
	st, err := c.env.FS.Stat(path)
	if err != nil {
		return nil, err
	}
	ino := inode(st)
	prev := c.prev.AuthLog
	var chunks [][]byte
	start := int64(0)
	if prev != nil && !c.first && prev.Path == path {
		if prev.Inode == ino && prev.Offset <= st.Size() {
			start = prev.Offset
		} else if rst, err := c.env.FS.Stat(path + ".1"); err == nil && inode(rst) == prev.Inode {
			if b, _, err := c.readFrom(path+".1", prev.Offset); err == nil {
				chunks = append(chunks, b)
			}
		}
	}
	b, end, err := c.readFrom(path, start)
	if err != nil {
		return nil, err
	}
	chunks = append(chunks, b)
	c.next.AuthLog = &fileCursor{Path: path, Inode: ino, Offset: end}
	var out []event
	for _, chunk := range chunks {
		sc := bufio.NewScanner(bytes.NewReader(chunk))
		sc.Buffer(make([]byte, 64*1024), 1<<20)
		for sc.Scan() {
			t, prog, msg, ok := parseSyslogLine(sc.Text(), c.now)
			if !ok {
				continue
			}
			if ev, ok := parseMessage(prog, msg, t); ok {
				ev.Source = path
				out = append(out, ev)
			}
		}
	}
	return out, nil
}

// utmp record layout on Linux (glibc, 384 bytes, same on 32 and 64 bit).
const (
	utmpSize      = 384
	utUserProcess = 7
)

// parseWtmp decodes wtmp records into accepted login events.
func parseWtmp(b []byte) []event {
	var out []event
	for off := 0; off+utmpSize <= len(b); off += utmpSize {
		r := b[off : off+utmpSize]
		if int16(binary.LittleEndian.Uint16(r[0:2])) != utUserProcess {
			continue
		}
		user := cstr(r[44:76])
		host := cstr(r[76:332])
		sec := int64(int32(binary.LittleEndian.Uint32(r[340:344])))
		addr := r[348:364]
		ip := ""
		if !allZero(addr[4:]) {
			ip = net.IP(slices.Clone(addr)).String()
		} else if !allZero(addr[:4]) {
			ip = net.IPv4(addr[0], addr[1], addr[2], addr[3]).String()
		} else if host != "" && !strings.HasPrefix(host, ":") {
			ip = host
		}
		if user == "" || ip == "" {
			continue // local console or X session
		}
		out = append(out, event{Time: time.Unix(sec, 0), Kind: accepted, User: user, IP: ip, Method: "wtmp", Count: 1, Source: "wtmp"})
	}
	return out
}

func cstr(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}

func allZero(b []byte) bool {
	for _, x := range b {
		if x != 0 {
			return false
		}
	}
	return true
}

func (c *collector) wtmp() ([]event, error) {
	const path = "/var/log/wtmp"
	st, err := c.env.FS.Stat(path)
	if err != nil {
		return nil, err
	}
	ino := inode(st)
	start := int64(0)
	if p := c.prev.Wtmp; p != nil && !c.first && p.Inode == ino && p.Offset <= st.Size() {
		start = p.Offset
	}
	start -= start % utmpSize
	b, end, err := c.readFrom(path, start)
	if err != nil {
		return nil, err
	}
	end -= int64(len(b) % utmpSize)
	c.next.Wtmp = &fileCursor{Path: path, Inode: ino, Offset: end}
	return parseWtmp(b), nil
}

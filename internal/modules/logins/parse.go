// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package logins

import (
	"regexp"
	"strconv"
	"strings"
	"time"
)

// kind is the type of an authentication event.
type kind int

const (
	failed      kind = iota // failed SSH authentication
	invalidUser             // SSH attempt for a user that does not exist
	accepted                // successful login
	sudoFail                // failed sudo authentication or not in sudoers
	suFail                  // failed su
)

// event is one parsed authentication event.
type event struct {
	Time   time.Time
	Kind   kind
	User   string
	IP     string // address or host name as logged; "" for local logins
	Method string // password, publickey, ... or "wtmp"
	Count  int    // attempts represented (sudo "3 incorrect password attempts")
	Source string // journald, /var/log/auth.log, wtmp
}

var (
	reFailed   = regexp.MustCompile(`^Failed (\S+) for (invalid user )?(\S*) ?from (\S+) port \d+`)
	reAccepted = regexp.MustCompile(`^Accepted (\S+) for (\S+) from (\S+) port \d+`)
	reInvalid  = regexp.MustCompile(`^Invalid user (\S*) ?from (\S+)`)
	reMaxAuth  = regexp.MustCompile(`maximum authentication attempts exceeded for (invalid user )?(\S*) ?from (\S+)`)
	reSudoPw   = regexp.MustCompile(`^\s*(\S+) : (\d+) incorrect password attempts?`)
	reSudoNot  = regexp.MustCompile(`^\s*(\S+) : (?:user NOT in sudoers|user NOT authorized on host)`)
	reSuShadow = regexp.MustCompile(`^FAILED SU \(to (\S+)\) (\S+) on`)
	reSuUtil   = regexp.MustCompile(`^FAILED su for (\S+) by (\S+)`)
)

// isSSHD reports whether a program name is the OpenSSH daemon.
func isSSHD(prog string) bool {
	return prog == "sshd" || prog == "sshd-session" || strings.HasPrefix(prog, "sshd[")
}

// parseMessage turns one log message of prog into an event.
func parseMessage(prog, msg string, t time.Time) (event, bool) {
	msg = strings.TrimSpace(msg)
	ev := event{Time: t, Count: 1}
	switch {
	case isSSHD(prog):
		if m := reAccepted.FindStringSubmatch(msg); m != nil {
			ev.Kind, ev.Method, ev.User, ev.IP = accepted, m[1], m[2], m[3]
			return ev, true
		}
		if m := reFailed.FindStringSubmatch(msg); m != nil {
			ev.Kind, ev.Method, ev.User, ev.IP = failed, m[1], m[3], m[4]
			return ev, true
		}
		if m := reInvalid.FindStringSubmatch(msg); m != nil {
			ev.Kind, ev.User, ev.IP = invalidUser, m[1], m[2]
			return ev, true
		}
		if m := reMaxAuth.FindStringSubmatch(msg); m != nil {
			ev.Kind, ev.User, ev.IP = failed, m[2], m[3]
			return ev, true
		}
	case prog == "sudo":
		if m := reSudoPw.FindStringSubmatch(msg); m != nil {
			ev.Kind, ev.User = sudoFail, m[1]
			ev.Count, _ = strconv.Atoi(m[2])
			return ev, true
		}
		if m := reSudoNot.FindStringSubmatch(msg); m != nil {
			ev.Kind, ev.User = sudoFail, m[1]
			return ev, true
		}
	case prog == "su":
		if m := reSuShadow.FindStringSubmatch(msg); m != nil {
			ev.Kind, ev.User = suFail, m[2]
			return ev, true
		}
		if m := reSuUtil.FindStringSubmatch(msg); m != nil {
			ev.Kind, ev.User = suFail, m[2]
			return ev, true
		}
	}
	return event{}, false
}

// parseSyslogLine parses a traditional ("Dec 11 17:28:04 host prog[1]: msg")
// or RFC 3339 ("2026-12-11T17:28:04.1+01:00 host prog[1]: msg") syslog line.
func parseSyslogLine(line string, now time.Time) (t time.Time, prog, msg string, ok bool) {
	var rest string
	if len(line) > 20 && line[4] == '-' && line[10] == 'T' {
		ts, r, found := strings.Cut(line, " ")
		if !found {
			return
		}
		var err error
		if t, err = time.Parse(time.RFC3339Nano, ts); err != nil {
			return
		}
		rest = r
	} else {
		if len(line) < 16 {
			return
		}
		pt, err := time.ParseInLocation("Jan _2 15:04:05", line[:15], now.Location())
		if err != nil {
			return
		}
		t = time.Date(now.Year(), pt.Month(), pt.Day(), pt.Hour(), pt.Minute(), pt.Second(), 0, now.Location())
		if t.After(now.Add(24 * time.Hour)) {
			t = t.AddDate(-1, 0, 0)
		}
		rest = strings.TrimSpace(line[15:])
	}
	// rest: "host prog[pid]: message"
	_, rest, found := strings.Cut(rest, " ")
	if !found {
		return
	}
	tag, m, found := strings.Cut(rest, ": ")
	if !found {
		return
	}
	if i := strings.IndexByte(tag, '['); i >= 0 {
		tag = tag[:i]
	}
	return t, tag, m, true
}

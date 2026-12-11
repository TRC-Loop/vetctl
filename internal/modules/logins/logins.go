// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

// Package logins analyses login activity since the last scan: failed-login
// bursts, root logins, logins from new IPs or countries, logins at odd hours
// and failed sudo or su attempts. It reads journald, auth.log/secure or
// wtmp and remembers where it stopped in the report state.
package logins

import (
	"context"
	"fmt"
	"net"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/TRC-Loop/vetctl/internal/config"
	"github.com/TRC-Loop/vetctl/internal/finding"
	"github.com/TRC-Loop/vetctl/internal/geoip"
	"github.com/TRC-Loop/vetctl/internal/scan"
)

// Module implements scan.Module.
type Module struct{}

// New returns the module.
func New() *Module { return &Module{} }

func (*Module) Name() string { return "logins" }
func (*Module) Description() string {
	return "Failed bursts, root logins, new IPs and countries, odd hours"
}

// maxBurstFindings caps individual burst findings; the rest are summarised.
const maxBurstFindings = 25

// firstWindow is how far back the very first scan looks.
const firstWindow = 24 * time.Hour

// Run performs the checks.
func (*Module) Run(ctx context.Context, env *scan.Env, r *scan.Reporter) error {
	cfg := env.Config.Logins
	now := time.Now()
	if env.Now != nil {
		now = env.Now()
	}
	var prev cursor
	first := !env.PrevState(r.StateKey("cursor"), &prev)
	c := &collector{env: env, prev: prev, first: first, now: now}
	c.since = now.Add(-firstWindow)
	if !first && !prev.Since.IsZero() {
		c.since = prev.Since.Add(-time.Minute)
	}
	events, errs := c.collect(ctx)
	for _, err := range errs {
		r.Error(err)
	}
	if len(c.used) == 0 {
		if len(errs) > 0 {
			return nil
		}
		return scan.Skip("no login source available")
	}
	r.SetState("cursor", c.next)
	if first {
		r.Info("first scan: reading logins of the last 24h from %s", strings.Join(c.used, ", "))
	} else {
		r.Info("read %d login events from %s", len(events), strings.Join(c.used, ", "))
	}

	ignore := parseNets(cfg.IgnoreIPs)
	var kept []event
	for _, e := range events {
		if e.IP != "" && ignore.contains(e.IP) {
			continue
		}
		kept = append(kept, e)
	}
	a := &analysis{env: env, r: r, cfg: cfg, events: kept, now: now, ctx: ctx}
	r.AddTotal(6)
	a.bursts()
	a.rootLogins()
	a.newIPs()
	a.countries()
	a.oddHours()
	a.privFailures()
	return ctx.Err()
}

type analysis struct {
	ctx    context.Context
	env    *scan.Env
	r      *scan.Reporter
	cfg    config.Logins
	events []event
	now    time.Time
}

func (a *analysis) acceptedEvents() []event {
	var out []event
	for _, e := range a.events {
		if e.Kind == accepted {
			out = append(out, e)
		}
	}
	return out
}

// blocker returns the fix for an IP, using whatever blocking tool exists.
func (a *analysis) blocker(ip string) *finding.Fix {
	fix := &finding.Fix{}
	if _, ok := a.env.Run.LookPath("cscli"); ok {
		fix.Commands = append(fix.Commands, fmt.Sprintf("cscli decisions add --ip %s --duration 24h --reason \"vetctl: ssh brute force\"", ip))
		fix.Note = "CrowdSec is installed: block the address with a decision."
	} else if _, ok := a.env.Run.LookPath("fail2ban-client"); ok {
		fix.Commands = append(fix.Commands, "fail2ban-client set sshd banip "+ip)
		fix.Note = "fail2ban is installed: ban the address in the sshd jail."
	} else {
		fix.Note = "No CrowdSec or fail2ban found. Install one of them to block brute force automatically, and disable SSH password authentication (PasswordAuthentication no)."
	}
	return fix
}

type burst struct {
	ip       string
	total    int
	inWindow int
	users    []string
	first    time.Time
	last     time.Time
	success  *event
}

// bursts finds IPs with at least failed_burst failures within burst_window.
func (a *analysis) bursts() {
	window := a.cfg.BurstWindow.Duration
	if window <= 0 {
		window = 5 * time.Minute
	}
	threshold := max(a.cfg.FailedBurst, 1)
	failedBy := map[string][]time.Time{}
	invalidBy := map[string][]time.Time{}
	users := map[string]map[string]bool{}
	for _, e := range a.events {
		if e.IP == "" || (e.Kind != failed && e.Kind != invalidUser) {
			continue
		}
		if e.Kind == failed {
			failedBy[e.IP] = append(failedBy[e.IP], e.Time)
		} else {
			invalidBy[e.IP] = append(invalidBy[e.IP], e.Time)
		}
		if users[e.IP] == nil {
			users[e.IP] = map[string]bool{}
		}
		if e.User != "" {
			users[e.IP][e.User] = true
		}
	}
	var found []burst
	for ip := range users {
		// "Invalid user" and "Failed password" often describe the same
		// attempt, so count whichever list is longer.
		times := failedBy[ip]
		if len(invalidBy[ip]) > len(times) {
			times = invalidBy[ip]
		}
		best, i := 0, 0
		for j := range times {
			for times[j].Sub(times[i]) > window {
				i++
			}
			best = max(best, j-i+1)
		}
		if best < threshold {
			continue
		}
		b := burst{ip: ip, total: len(times), inWindow: best, first: times[0], last: times[len(times)-1]}
		for u := range users[ip] {
			b.users = append(b.users, u)
		}
		sort.Strings(b.users)
		for _, e := range a.events {
			if e.Kind == accepted && e.IP == ip && !e.Time.Before(b.first) {
				e := e
				b.success = &e
				break
			}
		}
		found = append(found, b)
	}
	sort.Slice(found, func(i, j int) bool {
		if (found[i].success != nil) != (found[j].success != nil) {
			return found[i].success != nil
		}
		if found[i].total != found[j].total {
			return found[i].total > found[j].total
		}
		return found[i].ip < found[j].ip
	})
	if len(found) == 0 {
		a.r.Pass("burst", "no failed-login bursts")
		return
	}
	for n, b := range found {
		if n >= maxBurstFindings && b.success == nil {
			rest := found[n:]
			total := 0
			for _, x := range rest {
				total += x.total
			}
			a.r.Find(finding.Finding{
				Check:    "burst",
				Subject:  "burst:others",
				Severity: finding.Medium,
				Title:    fmt.Sprintf("%d more IPs with failed-login bursts (%d attempts)", len(rest), total),
				Detail:   "Only the " + fmt.Sprint(maxBurstFindings) + " busiest sources are listed individually. This much brute force usually means SSH is reachable from the internet with password authentication.",
				Fix:      a.blocker("<ip>"),
				Evidence: map[string]any{"ips": len(rest), "attempts": total},
			})
			return
		}
		users := strings.Join(b.users, ", ")
		if len(b.users) > 8 {
			users = strings.Join(b.users[:8], ", ") + fmt.Sprintf(" and %d more", len(b.users)-8)
		}
		ev := map[string]any{
			"ip": b.ip, "attempts": b.total, "max_in_window": b.inWindow,
			"first": b.first.Format(time.RFC3339), "last": b.last.Format(time.RFC3339), "users": b.users,
		}
		if b.success != nil {
			ev["login_user"] = b.success.User
			ev["login_time"] = b.success.Time.Format(time.RFC3339)
			a.r.Find(finding.Finding{
				Check:    "burst.success",
				Subject:  "burst-success:" + b.ip,
				Severity: finding.Critical,
				Title:    fmt.Sprintf("login as %s from %s succeeded after %d failed attempts", b.success.User, b.ip, b.total),
				Detail: fmt.Sprintf("%s had %d failed logins (users tried: %s) and then logged in successfully as %s at %s using %s. "+
					"This can mean a guessed password. Verify the login was legitimate; if not, treat the host as compromised.",
					b.ip, b.total, users, b.success.User, b.success.Time.Format("2006-01-02 15:04:05"), b.success.Method),
				Fix: &finding.Fix{
					Note:     "Check what the session did, rotate the account's credentials and block the address.",
					Commands: append([]string{"last -i | grep " + b.ip, "journalctl _COMM=sshd --since \"" + b.first.Format("2006-01-02 15:04") + "\" | grep " + b.ip}, a.blocker(b.ip).Commands...),
				},
				Tags:     []string{"brute-force"},
				Evidence: ev,
			})
			continue
		}
		a.r.Find(finding.Finding{
			Check:    "burst",
			Subject:  "burst:" + b.ip,
			Severity: finding.Medium,
			Title:    fmt.Sprintf("%d failed logins from %s (%d within %s)", b.total, b.ip, b.inWindow, window),
			Detail: fmt.Sprintf("Between %s and %s, %s failed to log in %d times. Users tried: %s.",
				b.first.Format("2006-01-02 15:04"), b.last.Format("15:04"), b.ip, b.total, users),
			Fix:      a.blocker(b.ip),
			Tags:     []string{"brute-force"},
			Evidence: ev,
		})
	}
}

// rootLogins reports successful remote logins as root.
func (a *analysis) rootLogins() {
	seen := map[string]bool{}
	n := 0
	for _, e := range a.acceptedEvents() {
		if e.User != "root" || seen[e.IP] {
			continue
		}
		seen[e.IP] = true
		n++
		a.r.Find(finding.Finding{
			Check:    "root",
			Subject:  "root:" + e.IP,
			Severity: finding.High,
			Title:    fmt.Sprintf("root logged in over SSH from %s", e.IP),
			Detail: fmt.Sprintf("root logged in from %s at %s using %s. Direct root logins leave no record of which person acted; "+
				"log in as a normal user and use sudo instead.", e.IP, e.Time.Format("2006-01-02 15:04:05"), e.Method),
			Fix: &finding.Fix{
				Note:     "Disable root login over SSH, after making sure another user can sudo.",
				Diff:     "---/etc/ssh/sshd_config\n+++ /etc/ssh/sshd_config\n-PermitRootLogin yes\n+PermitRootLogin no",
				Commands: []string{"sshd -t && systemctl reload ssh || systemctl reload sshd"},
			},
			Evidence: map[string]any{"ip": e.IP, "time": e.Time.Format(time.RFC3339), "method": e.Method},
		})
	}
	if n == 0 {
		a.r.Pass("root", "no root logins over SSH")
	}
}

// newIPs reports successful logins from IPs never seen before. The first
// scan only learns.
func (a *analysis) newIPs() {
	var known []string
	learned := a.env.PrevState(a.r.StateKey("known_ips"), &known)
	set := map[string]bool{}
	for _, ip := range known {
		set[ip] = true
	}
	n := 0
	for _, e := range a.acceptedEvents() {
		if set[e.IP] {
			continue
		}
		set[e.IP] = true
		known = append(known, e.IP)
		if !learned {
			continue
		}
		n++
		a.r.Find(finding.Finding{
			Check:    "new_ip",
			Subject:  "newip:" + e.IP,
			Severity: finding.Medium,
			Title:    fmt.Sprintf("login as %s from new IP %s", e.User, e.IP),
			Detail: fmt.Sprintf("%s logged in from %s at %s (%s). This address was not seen in earlier scans.",
				e.User, e.IP, e.Time.Format("2006-01-02 15:04:05"), e.Method),
			Fix:      &finding.Fix{Note: "If this was you, accept the finding. Otherwise check the session and the account's keys.", Commands: []string{"last -i | grep " + e.IP}},
			Evidence: map[string]any{"user": e.User, "ip": e.IP, "time": e.Time.Format(time.RFC3339)},
		})
	}
	if limit := a.cfg.MaxKnownIPs; limit > 0 && len(known) > limit {
		known = known[len(known)-limit:]
	}
	if known == nil {
		known = []string{}
	}
	a.r.SetState("known_ips", known)
	switch {
	case !learned:
		a.r.Pass("new_ip", "login IPs recorded as baseline")
	case n == 0:
		a.r.Pass("new_ip", "no logins from new IPs")
	}
}

// countries reports logins from new or disallowed countries.
func (a *analysis) countries() {
	g := a.cfg.GeoIP
	if g.Provider == "" && g.Database == "" {
		a.r.Done()
		return
	}
	path, err := geoip.Ensure(a.ctx, g, filepath.Join(a.env.Config.General.CacheDir), a.env.HTTP, a.env.Opts.Offline || a.env.Config.Feeds.Offline)
	if err != nil {
		a.r.Error(err)
		a.r.Done()
		return
	}
	db, err := geoip.Open(path)
	if err != nil {
		a.r.Error(err)
		a.r.Done()
		return
	}
	var known []string
	learned := a.env.PrevState(a.r.StateKey("known_countries"), &known)
	allowed := a.cfg.AllowedCountries
	n := 0
	reported := map[string]bool{}
	for _, e := range a.acceptedEvents() {
		ip := net.ParseIP(e.IP)
		if ip == nil || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
			continue
		}
		cc, err := db.Country(ip)
		if err != nil || cc == "" {
			continue
		}
		isNew := !slices.Contains(known, cc)
		if isNew {
			known = append(known, cc)
		}
		var why string
		switch {
		case len(allowed) > 0 && !slices.ContainsFunc(allowed, func(x string) bool { return strings.EqualFold(x, cc) }):
			why = "is not in logins.allowed_countries"
		case len(allowed) == 0 && isNew && learned:
			why = "was not seen in earlier scans"
		default:
			continue
		}
		if reported[cc] {
			continue
		}
		reported[cc] = true
		n++
		f := finding.Finding{
			Check:    "country",
			Subject:  "country:" + cc,
			Severity: finding.High,
			Title:    fmt.Sprintf("login as %s from %s (%s)", e.User, cc, e.IP),
			Detail:   fmt.Sprintf("%s logged in from %s at %s. The country %s %s.", e.User, e.IP, e.Time.Format("2006-01-02 15:04:05"), cc, why),
			Fix:      &finding.Fix{Note: "If the login was expected, add the country to logins.allowed_countries or accept the finding."},
			Evidence: map[string]any{"country": cc, "ip": e.IP, "user": e.User},
		}
		if attr := geoip.Attribution(g.Provider); attr != "" {
			f.Detail += "\n" + attr
		}
		if g.Provider == "dbip" {
			f.References = []string{"https://db-ip.com"}
		}
		a.r.Find(f)
	}
	slices.Sort(known)
	if known == nil {
		known = []string{}
	}
	a.r.SetState("known_countries", known)
	if n == 0 {
		a.r.Pass("country", "no logins from new or disallowed countries")
	}
}

// oddHours reports successful logins inside logins.odd_hours.
func (a *analysis) oddHours() {
	from, to, err := config.ParseHours(a.cfg.OddHours)
	if err != nil || from < 0 {
		a.r.Done()
		return
	}
	n := 0
	seen := map[string]bool{}
	for _, e := range a.acceptedEvents() {
		t := e.Time.In(a.now.Location())
		if !config.InHours(t, from, to) {
			continue
		}
		key := e.User + "@" + e.IP
		if seen[key] {
			continue
		}
		seen[key] = true
		n++
		a.r.Find(finding.Finding{
			Check:    "odd_hours",
			Subject:  "oddhours:" + key,
			Severity: finding.Medium,
			Title:    fmt.Sprintf("login as %s from %s at %s", e.User, e.IP, t.Format("15:04")),
			Detail:   fmt.Sprintf("%s logged in from %s at %s, inside logins.odd_hours (%s).", e.User, e.IP, t.Format("2006-01-02 15:04:05"), a.cfg.OddHours),
			Fix:      &finding.Fix{Note: "If night logins are normal here, change or clear logins.odd_hours."},
			Evidence: map[string]any{"user": e.User, "ip": e.IP, "time": t.Format(time.RFC3339)},
		})
	}
	if n == 0 {
		a.r.Pass("odd_hours", "no logins at odd hours")
	}
}

// privFailures reports failed sudo and su attempts per user.
func (a *analysis) privFailures() {
	type key struct {
		k    kind
		user string
	}
	counts := map[key]int{}
	lastAt := map[key]time.Time{}
	for _, e := range a.events {
		if e.Kind != sudoFail && e.Kind != suFail {
			continue
		}
		k := key{e.Kind, e.User}
		counts[k] += max(e.Count, 1)
		lastAt[k] = e.Time
	}
	if len(counts) == 0 {
		a.r.Pass("privilege", "no failed sudo or su attempts")
		return
	}
	keys := make([]key, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].k != keys[j].k {
			return keys[i].k < keys[j].k
		}
		return keys[i].user < keys[j].user
	})
	for _, k := range keys {
		tool := "sudo"
		if k.k == suFail {
			tool = "su"
		}
		a.r.Find(finding.Finding{
			Check:    "privilege",
			Subject:  tool + ":" + k.user,
			Severity: finding.Low,
			Title:    fmt.Sprintf("%d failed %s attempts by %s", counts[k], tool, k.user),
			Detail: fmt.Sprintf("%s failed to authenticate with %s %d times (last at %s). Usually a mistyped password; "+
				"repeated failures can mean someone is guessing.", k.user, tool, counts[k], lastAt[k].Format("2006-01-02 15:04")),
			Fix:      &finding.Fix{Commands: []string{fmt.Sprintf("journalctl _COMM=%s --since -1d", tool)}},
			Evidence: map[string]any{"user": k.user, "attempts": counts[k]},
		})
	}
}

// netList is a list of networks from logins.ignore_ips.
type netList []*net.IPNet

func parseNets(entries []string) netList {
	var out netList
	for _, e := range entries {
		e = strings.TrimSpace(e)
		if !strings.Contains(e, "/") {
			if ip := net.ParseIP(e); ip != nil {
				bits := 32
				if ip.To4() == nil {
					bits = 128
				}
				out = append(out, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
			}
			continue
		}
		if _, n, err := net.ParseCIDR(e); err == nil {
			out = append(out, n)
		}
	}
	return out
}

func (l netList) contains(s string) bool {
	ip := net.ParseIP(s)
	if ip == nil {
		return false
	}
	for _, n := range l {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

// Package surface checks the network attack surface: services listening
// on public addresses, Docker ports that bypass the host firewall, and TLS.
package surface

import (
	"context"
	"fmt"
	"net"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/TRC-Loop/vetctl/internal/docker"
	"github.com/TRC-Loop/vetctl/internal/finding"
	"github.com/TRC-Loop/vetctl/internal/procfs"
	"github.com/TRC-Loop/vetctl/internal/scan"
)

// Module implements scan.Module.
type Module struct{}

// New returns the module.
func New() *Module { return &Module{} }

func (*Module) Name() string        { return "surface" }
func (*Module) Description() string { return "Open ports, Docker firewall bypass, TLS" }

// SupportsTargets: with targets, only sockets of matching processes and containers are checked.
func (*Module) SupportsTargets() bool { return true }

// sensitivePorts are databases, caches and admin interfaces that should
// almost never be reachable from the internet.
var sensitivePorts = map[int]string{
	81: "Nginx Proxy Manager admin", 2375: "Docker API (plain)", 2376: "Docker API",
	3306: "MySQL/MariaDB", 5432: "PostgreSQL", 5984: "CouchDB", 6379: "Redis",
	8086: "InfluxDB", 9000: "admin UI (Portainer, PHP-FPM, MinIO)", 9200: "Elasticsearch",
	11211: "Memcached", 27017: "MongoDB", 2379: "etcd", 10250: "kubelet",
	5900: "VNC", 3389: "RDP", 15672: "RabbitMQ management", 8500: "Consul",
}

// clientUDPPorts are bound by clients on all interfaces and are not services.
var clientUDPPorts = map[int]bool{68: true, 546: true}

// Run performs the checks.
func (*Module) Run(ctx context.Context, env *scan.Env, r *scan.Reporter) error {
	snap, err := procfs.Shared(ctx, env)
	if err != nil {
		return fmt.Errorf("read sockets: %w", err)
	}
	fw := DetectFirewall(ctx, env.Run)
	if fw.Active {
		known := "allowed ports unknown"
		if fw.Known {
			known = "allowed ports read"
		}
		r.Info("%s active (%s)", fw.Name, known)
	} else {
		r.Info("no active ufw or firewalld found")
	}

	var dsnap *docker.Snapshot
	if ds, err := docker.SharedSnapshot(ctx, env); err == nil {
		dsnap = ds
	} else {
		r.Debug("docker: %v", err)
	}

	listen := groupListening(snap)
	r.SetState("ports", portState(listen))
	checkPublicPorts(env, r, listen, fw, dsnap)
	if dsnap != nil {
		checkDockerPorts(env, r, dsnap, fw)
	}
	checkTLS(ctx, env, r, listen)
	checkCertFiles(env, r)
	return ctx.Err()
}

// listener is a port listening on one or more addresses.
type listener struct {
	Proto   string // tcp or udp
	Port    int
	Addrs   []net.IP
	Public  bool
	Process string
	Proc    *procfs.Process
}

func (l listener) addr() string {
	for _, a := range l.Addrs {
		if a.IsUnspecified() {
			if a.To4() != nil {
				return "0.0.0.0"
			}
			return "[::]"
		}
	}
	if len(l.Addrs) > 0 {
		if l.Addrs[0].To4() == nil {
			return "[" + l.Addrs[0].String() + "]"
		}
		return l.Addrs[0].String()
	}
	return "?"
}

// groupListening merges IPv4 and IPv6 sockets of the same port.
func groupListening(snap *procfs.Snapshot) []listener {
	byKey := map[string]*listener{}
	var keys []string
	for _, s := range snap.Listening() {
		fam := s.Family()
		key := fam + "/" + strconv.Itoa(s.LocalPort)
		l, ok := byKey[key]
		if !ok {
			l = &listener{Proto: fam, Port: s.LocalPort}
			byKey[key] = l
			keys = append(keys, key)
		}
		if !slices.ContainsFunc(l.Addrs, func(a net.IP) bool { return a.Equal(s.LocalIP) }) {
			l.Addrs = append(l.Addrs, s.LocalIP)
		}
		if s.Public() {
			l.Public = true
		}
		if l.Proc == nil {
			if p, ok := snap.Owner(s); ok {
				l.Proc = p
				l.Process = p.Name()
			}
		}
	}
	var out []listener
	for _, k := range keys {
		out = append(out, *byKey[k])
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Proto != out[j].Proto {
			return out[i].Proto < out[j].Proto
		}
		return out[i].Port < out[j].Port
	})
	return out
}

// PortState returns the listening port baseline stored under the state key
// "surface.ports", e.g. "tcp/22 sshd public". The activity module uses it
// for drift.
func PortState(snap *procfs.Snapshot) []string { return portState(groupListening(snap)) }

// portState is the drift baseline: "tcp/22 sshd public".
func portState(ls []listener) []string {
	out := []string{}
	for _, l := range ls {
		name := l.Process
		if name == "" {
			name = "unknown"
		}
		s := fmt.Sprintf("%s/%d %s", l.Proto, l.Port, name)
		if l.Public {
			s += " public"
		}
		out = append(out, s)
	}
	return out
}

// containerFor finds the container publishing port, for docker-proxy sockets.
func containerFor(ds *docker.Snapshot, proto string, port int) *docker.ContainerJSON {
	if ds == nil {
		return nil
	}
	for i, c := range ds.Containers {
		for _, b := range publishedBindings(c) {
			if b.proto == proto && b.hostPort == port {
				return &ds.Containers[i]
			}
		}
	}
	return nil
}

// wanted applies software targets to a listener.
func wanted(env *scan.Env, l listener, ds *docker.Snapshot) bool {
	if len(env.Opts.Targets) == 0 {
		return true
	}
	if l.Proc != nil && (env.Opts.Wants(l.Proc.Name(), l.Proc.Comm) || env.Opts.MatchesTarget(l.Proc.Name())) {
		return true
	}
	if c := containerFor(ds, l.Proto, l.Port); c != nil {
		return env.Opts.MatchesTarget(c.Config.Image) || env.Opts.Wants(c.ContainerName())
	}
	return false
}

func checkPublicPorts(env *scan.Env, r *scan.Reporter, listen []listener, fw firewallLike, ds *docker.Snapshot) {
	allowed := env.Config.Surface.AllowedPublicPorts
	for _, l := range listen {
		if !l.Public || !wanted(env, l, ds) {
			continue
		}
		if l.Proto == "udp" && clientUDPPorts[l.Port] {
			continue
		}
		name := l.Process
		if c := containerFor(ds, l.Proto, l.Port); c != nil && (name == "" || name == "docker-proxy") {
			continue // reported by the Docker published port check
		}
		r.AddTotal(1)
		if name == "" {
			name = "unknown process"
		}
		check := "port.public"
		subject := fmt.Sprintf("%s/%d", l.Proto, l.Port)
		if slices.Contains(allowed, l.Port) {
			r.Pass(check, fmt.Sprintf("%s on %s:%d is an allowed public port", name, l.addr(), l.Port))
			continue
		}
		if !fw.Allows(l.Proto, l.Port) {
			r.Pass(check, fmt.Sprintf("%s on %s:%d is blocked by %s", name, l.addr(), l.Port, fw.FirewallName()))
			continue
		}
		sev := finding.Medium
		what := ""
		if desc, ok := sensitivePorts[l.Port]; ok {
			sev = finding.High
			what = " (" + desc + ")"
		} else if l.Proto == "udp" {
			sev = finding.Low
		}
		detail := fmt.Sprintf("%s listens on %s port %d on %s, which is reachable from other hosts%s.",
			name, strings.ToUpper(l.Proto), l.Port, l.addr(), what)
		switch {
		case fw.IsActive() && !fw.IsKnown():
			detail += fmt.Sprintf(" %s is active, but its rules could not be read, so the port may be filtered.", fw.FirewallName())
		case !fw.IsActive():
			detail += " No active host firewall (ufw or firewalld) was found."
		default:
			detail += fmt.Sprintf(" %s allows this port.", fw.FirewallName())
		}
		detail += "\nIf the port should be public, add it to surface.allowed_public_ports."
		fix := &finding.Fix{
			Note: "Bind the service to 127.0.0.1 (or a private interface) if only local clients need it, or block the port in the firewall.",
			Commands: []string{
				fmt.Sprintf("ss -tulpn 'sport = :%d'", l.Port),
			},
		}
		if fw.FirewallName() == "firewalld" {
			fix.Commands = append(fix.Commands, fmt.Sprintf("firewall-cmd --permanent --remove-port=%d/%s && firewall-cmd --reload", l.Port, l.Proto))
		} else {
			fix.Commands = append(fix.Commands, fmt.Sprintf("ufw deny %d/%s", l.Port, l.Proto))
		}
		r.Find(finding.Finding{
			Check:    check,
			Subject:  subject,
			Severity: sev,
			Title:    fmt.Sprintf("%s listening on %s:%d%s", name, l.addr(), l.Port, protoSuffix(l.Proto)),
			Detail:   detail,
			Fix:      fix,
			Evidence: map[string]any{"process": name, "addresses": ipStrings(l.Addrs), "port": l.Port, "proto": l.Proto},
		})
	}
}

func protoSuffix(proto string) string {
	if proto == "udp" {
		return "/udp"
	}
	return ""
}

func ipStrings(ips []net.IP) []string {
	var out []string
	for _, ip := range ips {
		out = append(out, ip.String())
	}
	return out
}

// firewallLike lets tests swap the firewall.
type firewallLike interface {
	Allows(proto string, port int) bool
	IsActive() bool
	IsKnown() bool
	FirewallName() string
}

func (f Firewall) IsActive() bool { return f.Active }
func (f Firewall) IsKnown() bool  { return f.Known }
func (f Firewall) FirewallName() string {
	if f.Name == "" {
		return "the firewall"
	}
	return f.Name
}

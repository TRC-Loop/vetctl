// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package surface

import (
	"fmt"
	"net"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/TRC-Loop/vetctl/internal/docker"
	"github.com/TRC-Loop/vetctl/internal/finding"
	"github.com/TRC-Loop/vetctl/internal/scan"
)

type binding struct {
	proto    string
	hostIP   string
	hostPort int
	ctPort   int
}

func (b binding) public() bool {
	ip := net.ParseIP(b.hostIP)
	return b.hostIP == "" || ip == nil || ip.IsUnspecified() || !ip.IsLoopback()
}

// publishedBindings returns the host bindings of a container, preferring
// the live NetworkSettings over the requested HostConfig.
func publishedBindings(c docker.ContainerJSON) []binding {
	src := c.NetworkSettings.Ports
	if len(src) == 0 {
		src = c.HostConfig.PortBindings
	}
	var out []binding
	for spec, binds := range src {
		port, proto, _ := strings.Cut(spec, "/")
		if proto == "" {
			proto = "tcp"
		}
		ct, _ := strconv.Atoi(port)
		for _, b := range binds {
			hp, err := strconv.Atoi(b.HostPort)
			if err != nil || hp == 0 {
				continue
			}
			nb := binding{proto: proto, hostIP: b.HostIP, hostPort: hp, ctPort: ct}
			if !slices.Contains(out, nb) {
				out = append(out, nb)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].hostPort != out[j].hostPort {
			return out[i].hostPort < out[j].hostPort
		}
		return out[i].hostIP < out[j].hostIP
	})
	return out
}

// checkDockerPorts reports container ports published on all interfaces.
// Docker inserts its own iptables rules ahead of ufw and firewalld, so a
// published port is reachable even when the host firewall "blocks" it.
func checkDockerPorts(env *scan.Env, r *scan.Reporter, ds *docker.Snapshot, fw firewallLike) {
	allowed := env.Config.Surface.AllowedPublicPorts
	for _, c := range ds.Containers {
		if len(env.Opts.Targets) > 0 && !env.Opts.MatchesTarget(c.Config.Image) && !env.Opts.Wants(c.ContainerName()) {
			continue
		}
		name := c.ContainerName()
		seen := map[string]bool{}
		for _, b := range publishedBindings(c) {
			if !b.public() {
				continue
			}
			key := fmt.Sprintf("%s/%d", b.proto, b.hostPort)
			if seen[key] {
				continue // IPv4 and IPv6 binding of the same port
			}
			seen[key] = true
			r.AddTotal(1)
			desc, sensitive := sensitivePorts[b.hostPort]
			if !sensitive {
				desc, sensitive = sensitivePorts[b.ctPort]
			}
			if slices.Contains(allowed, b.hostPort) && !sensitive {
				r.Pass("docker.published", fmt.Sprintf("docker: %s publishes allowed port %d", name, b.hostPort))
				continue
			}
			addr := b.hostIP
			if addr == "" {
				addr = "0.0.0.0"
			}
			composeLine := fmt.Sprintf("127.0.0.1:%d:%d", b.hostPort, b.ctPort)
			fix := &finding.Fix{
				Note: "Publish the port on 127.0.0.1 only and put a reverse proxy in front, or filter it in the DOCKER-USER chain, which Docker evaluates before its own rules.",
				Diff: fmt.Sprintf(" ports:\n-  - \"%d:%d\"\n+  - \"%s\"", b.hostPort, b.ctPort, composeLine),
				Commands: []string{
					fmt.Sprintf("iptables -I DOCKER-USER -p %s --dport %d ! -s 127.0.0.1 -j DROP", b.proto, b.ctPort),
				},
			}
			what := ""
			if sensitive {
				what = " (" + desc + ")"
			}
			if fw.IsActive() {
				sev := finding.High
				if sensitive {
					sev = finding.Critical
				}
				r.Find(finding.Finding{
					Check:    "docker.bypass",
					Subject:  name + " " + key,
					Severity: sev,
					Title:    fmt.Sprintf("docker: port %d published, bypasses %s", b.hostPort, fw.FirewallName()),
					Detail: fmt.Sprintf("Container %s (%s) publishes %s port %d on %s%s. %s is active, but Docker adds iptables rules that are evaluated before %s's, so the port is reachable from the internet regardless of %s rules.",
						name, c.Config.Image, strings.ToUpper(b.proto), b.hostPort, addr, what, fw.FirewallName(), fw.FirewallName(), fw.FirewallName()),
					Fix:        fix,
					References: []string{"https://docs.docker.com/engine/network/packet-filtering-firewalls/"},
					Evidence:   map[string]any{"container": name, "image": c.Config.Image, "host_ip": addr, "host_port": b.hostPort, "container_port": b.ctPort},
				})
				continue
			}
			sev := finding.Medium
			if sensitive {
				sev = finding.High
			}
			r.Find(finding.Finding{
				Check:    "docker.published",
				Subject:  name + " " + key,
				Severity: sev,
				Title:    fmt.Sprintf("docker: %s publishes port %d on all interfaces%s", name, b.hostPort, what),
				Detail: fmt.Sprintf("Container %s (%s) publishes %s port %d on %s, reachable from other hosts. No active host firewall was found.",
					name, c.Config.Image, strings.ToUpper(b.proto), b.hostPort, addr),
				Fix:      fix,
				Evidence: map[string]any{"container": name, "image": c.Config.Image, "host_ip": addr, "host_port": b.hostPort, "container_port": b.ctPort},
			})
		}
	}
}

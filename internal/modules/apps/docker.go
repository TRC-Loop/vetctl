// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package apps

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/TRC-Loop/vetctl/internal/config"
	"github.com/TRC-Loop/vetctl/internal/docker"
	"github.com/TRC-Loop/vetctl/internal/finding"
	"github.com/TRC-Loop/vetctl/internal/procfs"
)

const dockerRef = "https://docs.docker.com/engine/security/"

// dockerFacts is everything the daemon checks look at.
type dockerFacts struct {
	DaemonJSONPath string
	DaemonJSON     []byte // nil when the file does not exist
	Info           *docker.Info
	Cmdlines       [][]string // dockerd command lines
	UnitLines      []string   // ExecStart lines from systemd units and drop-ins
	Socket         string
	SocketMode     fs.FileMode
	SocketGroup    string
	SocketFound    bool
	GroupMembers   []string // members of the docker group
}

type daemonConfig struct {
	UsernsRemap     string            `json:"userns-remap"`
	LiveRestore     *bool             `json:"live-restore"`
	NoNewPrivileges *bool             `json:"no-new-privileges"`
	ICC             *bool             `json:"icc"`
	LogDriver       string            `json:"log-driver"`
	LogOpts         map[string]string `json:"log-opts"`
	Hosts           []string          `json:"hosts"`
	TLS             *bool             `json:"tls"`
	TLSVerify       *bool             `json:"tlsverify"`
	IPTables        *bool             `json:"iptables"`
}

// tcpHostsWithoutTLS returns tcp:// listen addresses when TLS verification is off.
func tcpHostsWithoutTLS(hosts []string, tlsverify bool) []string {
	if tlsverify {
		return nil
	}
	var out []string
	for _, h := range hosts {
		if strings.HasPrefix(h, "tcp://") {
			out = append(out, h)
		}
	}
	return out
}

// flagHosts extracts -H/--host values and whether --tlsverify is set.
func flagHosts(args []string) (hosts []string, tlsverify bool) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-H" || a == "--host":
			if i+1 < len(args) {
				hosts = append(hosts, args[i+1])
				i++
			}
		case strings.HasPrefix(a, "-H="), strings.HasPrefix(a, "--host="):
			hosts = append(hosts, a[strings.IndexByte(a, '=')+1:])
		case strings.HasPrefix(a, "-H") && len(a) > 2:
			hosts = append(hosts, a[2:])
		case a == "--tlsverify" || a == "--tlsverify=true":
			tlsverify = true
		}
	}
	return hosts, tlsverify
}

func analyzeDaemon(f dockerFacts) results {
	var rs results
	var dc daemonConfig
	if f.DaemonJSON != nil {
		if err := json.Unmarshal(f.DaemonJSON, &dc); err != nil {
			rs.find(finding.Finding{
				Check: "docker.daemon_json", Subject: "docker:daemon:daemon_json", Severity: finding.Medium,
				Title:  "docker: " + f.DaemonJSONPath + " is not valid JSON",
				Detail: "dockerd refuses to start with an invalid daemon.json: " + err.Error(),
				Fix:    &finding.Fix{Commands: []string{"python3 -m json.tool " + f.DaemonJSONPath}},
			})
		}
	}

	// Unauthenticated TCP socket: anyone who can reach it is root on the host.
	var exposed []string
	exposed = append(exposed, tcpHostsWithoutTLS(dc.Hosts, dc.TLSVerify != nil && *dc.TLSVerify)...)
	for _, cl := range f.Cmdlines {
		h, v := flagHosts(cl)
		exposed = append(exposed, tcpHostsWithoutTLS(h, v || (dc.TLSVerify != nil && *dc.TLSVerify))...)
	}
	for _, l := range f.UnitLines {
		h, v := flagHosts(strings.Fields(l))
		exposed = append(exposed, tcpHostsWithoutTLS(h, v || (dc.TLSVerify != nil && *dc.TLSVerify))...)
	}
	slices.Sort(exposed)
	exposed = slices.Compact(exposed)
	if len(exposed) > 0 {
		rs.find(finding.Finding{
			Check: "docker.tcp_socket", Subject: "docker:daemon:tcp_socket", Severity: finding.Critical,
			Title: "docker: API listens on " + strings.Join(exposed, ", ") + " without TLS",
			Detail: "The Docker API is reachable over TCP without client certificate verification. " +
				"Anyone who can connect gets root on this host.",
			Fix: &finding.Fix{
				Note: "Remove the tcp:// host or enable mutual TLS (tlsverify with a CA, cert and key). Use SSH (DOCKER_HOST=ssh://...) for remote access instead.",
				Diff: "  \"hosts\": [\n-   \"tcp://0.0.0.0:2375\",\n    \"unix:///var/run/docker.sock\"\n  ]",
			},
			References: []string{"https://docs.docker.com/engine/security/protect-access/"},
			Evidence:   map[string]any{"hosts": exposed},
		})
	} else {
		rs.pass("docker.tcp_socket", "docker: API not exposed over TCP without TLS")
	}

	if f.SocketFound {
		if f.SocketMode.Perm()&0o002 != 0 {
			rs.find(finding.Finding{
				Check: "docker.socket_perms", Subject: "docker:daemon:socket_perms", Severity: finding.Critical,
				Title:      fmt.Sprintf("docker: %s is world-writable (%04o)", f.Socket, f.SocketMode.Perm()),
				Detail:     "Every local user can control Docker and therefore become root.",
				Fix:        &finding.Fix{Commands: []string{"chmod 660 " + f.Socket, "systemctl restart docker.socket"}},
				References: []string{"https://docs.docker.com/engine/security/#docker-daemon-attack-surface"},
			})
		} else {
			rs.pass("docker.socket_perms", "docker: socket is not world-writable")
		}
	}

	if dc.UsernsRemap == "" && !securityOpt(f.Info, "userns") {
		rs.find(daemonOpt("userns_remap", finding.Low, "user namespace remapping is off",
			"Root inside a container is root on the host. With userns-remap, container root maps to an unprivileged host user.",
			`+ "userns-remap": "default",`, "https://docs.docker.com/engine/security/userns-remap/"))
	} else {
		rs.pass("docker.userns_remap", "docker: user namespace remapping enabled")
	}
	if dc.NoNewPrivileges == nil || !*dc.NoNewPrivileges {
		rs.find(daemonOpt("no_new_privileges", finding.Low, "no-new-privileges is not the default",
			"Processes in containers can gain privileges through setuid binaries.",
			`+ "no-new-privileges": true,`, dockerRef))
	} else {
		rs.pass("docker.no_new_privileges", "docker: no-new-privileges is the default")
	}
	if dc.LiveRestore == nil || !*dc.LiveRestore {
		rs.find(daemonOpt("live_restore", finding.Low, "live-restore is off",
			"Containers stop whenever dockerd restarts, for example during package updates.",
			`+ "live-restore": true,`, "https://docs.docker.com/engine/daemon/live-restore/"))
	} else {
		rs.pass("docker.live_restore", "docker: live-restore enabled")
	}
	if dc.ICC == nil || *dc.ICC {
		rs.find(daemonOpt("icc", finding.Low, "inter-container communication on the default bridge is allowed",
			"All containers on the default bridge network can reach each other on any port.",
			`+ "icc": false,`, dockerRef))
	} else {
		rs.pass("docker.icc", "docker: inter-container communication restricted")
	}
	driver := dc.LogDriver
	if driver == "" {
		driver = "json-file"
	}
	if (driver == "json-file") && dc.LogOpts["max-size"] == "" {
		rs.find(daemonOpt("log_limits", finding.Low, "container logs are not size limited",
			"The json-file log driver keeps logs forever by default; a chatty container can fill the disk.",
			"+ \"log-opts\": { \"max-size\": \"10m\", \"max-file\": \"3\" },", "https://docs.docker.com/engine/logging/drivers/json-file/"))
	} else {
		rs.pass("docker.log_limits", "docker: container logs are limited")
	}
	if dc.IPTables != nil && !*dc.IPTables {
		rs.find(daemonOpt("iptables", finding.Medium, "iptables management is disabled",
			"With iptables disabled, published ports and container isolation depend entirely on rules you maintain yourself.",
			`- "iptables": false,`, "https://docs.docker.com/engine/network/packet-filtering-firewalls/"))
	}
	return rs
}

func securityOpt(info *docker.Info, name string) bool {
	if info == nil {
		return false
	}
	for _, o := range info.SecurityOptions {
		if strings.Contains(o, "name="+name) {
			return true
		}
	}
	return false
}

func daemonOpt(check string, sev finding.Severity, title, detail, diff, ref string) finding.Finding {
	return finding.Finding{
		Check: "docker." + check, Subject: "docker:daemon:" + check, Severity: sev,
		Title:  "docker: " + title,
		Detail: detail,
		Fix: &finding.Fix{
			Note:     "Add to /etc/docker/daemon.json, then restart Docker:",
			Diff:     "  {\n  " + diff + "\n  }",
			Commands: []string{"systemctl restart docker"},
		},
		References: []string{ref},
	}
}

var dangerousCaps = map[string]finding.Severity{
	"ALL": finding.Critical, "SYS_ADMIN": finding.High, "NET_ADMIN": finding.High,
	"SYS_PTRACE": finding.High, "SYS_MODULE": finding.High, "DAC_READ_SEARCH": finding.High,
	"SYS_RAWIO": finding.High, "BPF": finding.High, "PERFMON": finding.Medium,
}

var sensitiveMounts = []string{"/", "/etc", "/root", "/var/run", "/run", "/proc", "/sys", "/boot", "/var/lib/docker", "/home", "/dev"}

func isDockerSocket(src string) bool {
	switch src {
	case "/var/run/docker.sock", "/run/docker.sock", "/var/run/podman/podman.sock", "/run/podman/podman.sock":
		return true
	}
	return false
}

// analyzeContainer checks one running container.
func analyzeContainer(c docker.ContainerJSON, created time.Time, cfg config.AppDocker, now time.Time) results {
	var rs results
	name := containerName(c)
	ref := imageRef(c)
	subj := func(check string) string { return "docker:container/" + name + ":" + check }
	compose := func(diff string) *finding.Fix {
		return &finding.Fix{Note: "Change the service " + name + " in your compose file (or the matching docker run flags) and recreate it:", Diff: diff,
			Commands: []string{"docker compose up -d " + name}}
	}
	allowed := func(list []string) bool { return slices.Contains(list, name) }

	if c.HostConfig.Privileged && !allowed(cfg.AllowPrivileged) {
		rs.find(finding.Finding{
			Check: "docker.privileged", Subject: subj("privileged"), Severity: finding.Critical,
			Title:      "docker: container " + name + " runs privileged",
			Detail:     "A privileged container has all capabilities and access to host devices. Escaping to the host is trivial.",
			Fix:        compose("  services:\n    " + name + ":\n-     privileged: true\n+     cap_add: [ ONLY_WHAT_IS_NEEDED ]"),
			References: []string{"https://docs.docker.com/engine/containers/run/#runtime-privilege-and-linux-capabilities"},
			Evidence:   map[string]any{"image": ref},
		})
	} else {
		rs.pass("docker.privileged", "docker: "+name+" is not privileged")
	}

	var badCaps []string
	capSev := finding.None
	for _, cp := range c.HostConfig.CapAdd {
		cp = strings.TrimPrefix(strings.ToUpper(cp), "CAP_")
		if s, ok := dangerousCaps[cp]; ok {
			badCaps = append(badCaps, cp)
			capSev = max(capSev, s)
		}
	}
	if len(badCaps) > 0 && !c.HostConfig.Privileged && !allowed(cfg.AllowPrivileged) {
		rs.find(finding.Finding{
			Check: "docker.capabilities", Subject: subj("capabilities"), Severity: capSev,
			Title:    "docker: container " + name + " has dangerous capabilities: " + strings.Join(badCaps, ", "),
			Detail:   "These capabilities allow container escapes or control over the host network or kernel.",
			Fix:      compose("  cap_add:\n-   - " + strings.Join(badCaps, "\n-   - ")),
			Evidence: map[string]any{"cap_add": c.HostConfig.CapAdd},
		})
	}

	if c.HostConfig.PidMode == "host" && !allowed(cfg.AllowHostNetwork) {
		rs.find(finding.Finding{
			Check: "docker.host_pid", Subject: subj("host_pid"), Severity: finding.High,
			Title:  "docker: container " + name + " shares the host PID namespace",
			Detail: "The container sees and can signal every process on the host.",
			Fix:    compose("-   pid: host"),
		})
	}
	if c.HostConfig.NetworkMode == "host" && !allowed(cfg.AllowHostNetwork) {
		rs.find(finding.Finding{
			Check: "docker.host_network", Subject: subj("host_network"), Severity: finding.Medium,
			Title:  "docker: container " + name + " uses the host network",
			Detail: "Every port the container opens listens directly on the host, and the container can reach services bound to localhost.",
			Fix:    compose("-   network_mode: host\n+   ports:\n+     - \"127.0.0.1:PORT:PORT\""),
		})
	} else {
		rs.pass("docker.host_network", "docker: "+name+" uses its own network namespace")
	}
	if c.HostConfig.IpcMode == "host" {
		rs.find(finding.Finding{
			Check: "docker.host_ipc", Subject: subj("host_ipc"), Severity: finding.Medium,
			Title: "docker: container " + name + " shares the host IPC namespace",
			Fix:   compose("-   ipc: host"),
		})
	}

	for _, m := range c.Mounts {
		if m.Type != "bind" && m.Type != "" {
			continue
		}
		if isDockerSocket(m.Source) {
			if allowed(cfg.AllowSocketMount) {
				continue
			}
			rs.find(finding.Finding{
				Check: "docker.socket_mount", Subject: subj("socket_mount"), Severity: finding.High,
				Title: "docker: container " + name + " has the Docker socket mounted",
				Detail: "Access to " + m.Source + " is root on the host, even when mounted read-only. " +
					"Tools like Portainer, Traefik or Watchtower need it; put a filtering proxy such as docker-socket-proxy in front, " +
					"or allow this container with apps.docker.allow_socket_mount.",
				Fix:        compose("  volumes:\n-   - " + m.Source + ":" + m.Destination + "\n+ environment:\n+   - DOCKER_HOST=tcp://docker-socket-proxy:2375"),
				References: []string{"https://github.com/Tecnativa/docker-socket-proxy"},
			})
			continue
		}
		src := strings.TrimSuffix(m.Source, "/")
		if src == "" {
			src = "/"
		}
		if slices.Contains(sensitiveMounts, src) && (m.RW || src == "/") {
			sev := finding.High
			mode := "read-write"
			if !m.RW {
				sev, mode = finding.Medium, "read-only"
			}
			rs.find(finding.Finding{
				Check: "docker.sensitive_mount", Subject: subj("mount:" + src), Severity: sev,
				Title:  fmt.Sprintf("docker: container %s mounts host %s %s", name, src, mode),
				Detail: "A compromised container can read or modify sensitive host files through this mount.",
				Fix:    compose(fmt.Sprintf("  volumes:\n-   - %s:%s\n+   - /path/only/needed:%s:ro", m.Source, m.Destination, m.Destination)),
			})
		}
	}

	user := strings.TrimSpace(c.Config.User)
	if (user == "" || user == "root" || user == "0" || strings.HasPrefix(user, "0:") || strings.HasPrefix(user, "root:")) && !allowed(cfg.AllowRoot) {
		rs.find(finding.Finding{
			Check: "docker.root_user", Subject: subj("root_user"), Severity: finding.Low,
			Title:  "docker: container " + name + " runs as root",
			Detail: "Without user namespace remapping, root in the container is root on the host if it escapes. Many images support a non-root user.",
			Fix:    compose("+   user: \"1000:1000\""),
		})
	} else {
		rs.pass("docker.root_user", "docker: "+name+" runs as a non-root user")
	}

	tag := imageTag(ref)
	if tag == "latest" {
		rs.find(finding.Finding{
			Check: "docker.latest_tag", Subject: subj("latest_tag"), Severity: finding.Low,
			Title:  "docker: container " + name + " uses an unpinned image (" + ref + ")",
			Detail: "The :latest tag makes it unclear which version runs and makes updates and rollbacks unpredictable.",
			Fix:    compose(fmt.Sprintf("-   image: %s\n+   image: %s:<version>", ref, strings.TrimSuffix(ref, ":latest"))),
		})
	} else {
		rs.pass("docker.latest_tag", "docker: "+name+" uses a pinned image")
	}

	if p := c.HostConfig.RestartPolicy.Name; p == "" || p == "no" {
		rs.find(finding.Finding{
			Check: "docker.restart_policy", Subject: subj("restart_policy"), Severity: finding.Low,
			Title: "docker: container " + name + " has no restart policy",
			Fix:   compose("+   restart: unless-stopped"),
		})
	}
	if c.HostConfig.Memory == 0 {
		rs.find(finding.Finding{
			Check: "docker.memory_limit", Subject: subj("memory_limit"), Severity: finding.Low,
			Title:  "docker: container " + name + " has no memory limit",
			Detail: "A leak or attack in this container can exhaust the memory of the whole host.",
			Fix:    compose("+   mem_limit: 512m"),
		})
	} else {
		rs.pass("docker.memory_limit", "docker: "+name+" has a memory limit")
	}

	if !created.IsZero() {
		age := now.Sub(created)
		if age > 180*24*time.Hour {
			rs.find(finding.Finding{
				Check: "docker.image_age", Subject: subj("image_age"), Severity: finding.Medium,
				Title:    fmt.Sprintf("docker: image of %s is %d days old (%s)", name, int(age.Hours()/24), ref),
				Detail:   "Old images usually contain known vulnerabilities in their OS packages and libraries.",
				Fix:      &finding.Fix{Commands: []string{"docker compose pull " + name, "docker compose up -d " + name}},
				Evidence: map[string]any{"created": created.Format("2006-01-02")},
			})
		} else {
			rs.pass("docker.image_age", "docker: image of "+name+" is recent")
		}
	}
	return rs
}

// checkDocker runs the daemon and container checks. It returns 1 when
// Docker was found.
func (st *run) checkDocker() int {
	env, r := st.env, st.r
	cfg := env.Config.Apps.Docker
	sockPath := env.Config.Docker.Socket
	_, haveCLI := env.Run.LookPath("dockerd")
	sockInfo, sockErr := env.FS.Stat(sockPath)
	if st.api == nil && sockErr != nil && !haveCLI {
		r.Info("docker not found")
		return 0
	}

	f := dockerFacts{Socket: sockPath, DaemonJSONPath: cfg.DaemonConfig}
	if b, err := env.FS.ReadFile(cfg.DaemonConfig); err == nil {
		f.DaemonJSON = b
	}
	if sockErr == nil {
		f.SocketFound = true
		f.SocketMode = sockInfo.Mode()
		if s, ok := sockInfo.Sys().(*syscall.Stat_t); ok {
			f.SocketGroup = fmt.Sprint(s.Gid)
		}
	}
	if st.api != nil {
		if info, err := st.api.Info(st.ctx); err == nil {
			f.Info = info
			r.Info("docker %s, %d running %s", info.ServerVersion, len(st.snap.Containers), plural(len(st.snap.Containers), "container", "containers"))
		}
	}
	if procs, err := procfs.Processes(env.FS); err == nil {
		for _, p := range procs {
			if p.Name() == "dockerd" {
				f.Cmdlines = append(f.Cmdlines, p.Cmdline)
			}
		}
	}
	for _, pat := range []string{"/lib/systemd/system/docker.service", "/usr/lib/systemd/system/docker.service", "/etc/systemd/system/docker.service", "/etc/systemd/system/docker.service.d/*.conf"} {
		files, _ := env.FS.Glob(pat)
		for _, p := range files {
			b, err := env.FS.ReadFile(p)
			if err != nil {
				continue
			}
			for line := range strings.SplitSeq(string(b), "\n") {
				if strings.HasPrefix(strings.TrimSpace(line), "ExecStart=") {
					f.UnitLines = append(f.UnitLines, strings.TrimPrefix(strings.TrimSpace(line), "ExecStart="))
				}
			}
		}
	}
	if b, err := env.FS.ReadFile("/etc/group"); err == nil {
		for line := range strings.SplitSeq(string(b), "\n") {
			parts := strings.Split(line, ":")
			if len(parts) == 4 && parts[0] == "docker" && parts[3] != "" {
				f.GroupMembers = strings.Split(parts[3], ",")
			}
		}
	}
	if len(f.GroupMembers) > 0 {
		r.Info("docker group members (root equivalent): %s", strings.Join(f.GroupMembers, ", "))
	}
	emit(r, analyzeDaemon(f))

	if st.snap != nil {
		var all results
		for _, c := range st.snap.Containers {
			all = append(all, analyzeContainer(c, st.imageCreated(c), cfg, st.now)...)
		}
		emit(r, groupRoutine(all))
	}
	return 1
}

// routineChecks are container checks that typically fire for most
// containers. Reported one finding per container they would bury the
// findings that matter (a mounted Docker socket, a privileged container),
// so containers with the same issue share one finding.
var routineChecks = map[string]string{
	"docker.root_user":      "run as root",
	"docker.memory_limit":   "have no memory limit",
	"docker.latest_tag":     "use an unpinned image (:latest)",
	"docker.restart_policy": "have no restart policy",
	"docker.image_age":      "run images older than 180 days",
}

// groupRoutine merges findings of routineChecks across containers when two
// or more containers share them. Other findings and passes are unchanged.
func groupRoutine(rs results) results {
	byCheck := map[string][]finding.Finding{}
	var out results
	for _, x := range rs {
		if !x.pass {
			if _, ok := routineChecks[x.f.Check]; ok {
				byCheck[x.f.Check] = append(byCheck[x.f.Check], x.f)
				continue
			}
		}
		out = append(out, x)
	}
	checks := make([]string, 0, len(byCheck))
	for c := range byCheck {
		checks = append(checks, c)
	}
	slices.Sort(checks)
	for _, check := range checks {
		fs := byCheck[check]
		if len(fs) == 1 {
			out = append(out, result{f: fs[0]})
			continue
		}
		names := make([]string, 0, len(fs))
		sev := finding.Low
		var lines strings.Builder
		for _, f := range fs {
			name := containerFromSubject(f.Subject)
			names = append(names, name)
			sev = max(sev, f.Severity)
			lines.WriteString("  " + strings.TrimPrefix(f.Title, "docker: ") + "\n")
		}
		shown := names
		more := ""
		if len(shown) > 4 {
			more = fmt.Sprintf(", +%d more", len(shown)-4)
			shown = shown[:4]
		}
		fix := fs[0].Fix
		if fix != nil {
			fx := *fix
			fx.Note = "For each container listed: " + strings.TrimPrefix(fx.Note, "Change the service "+names[0]+" in your compose file (or the matching docker run flags) and recreate it:")
			fix = &fx
		}
		out = append(out, result{f: finding.Finding{
			Check:    check,
			Subject:  "docker:containers:" + strings.TrimPrefix(check, "docker."),
			Severity: sev,
			Title:    fmt.Sprintf("docker: %d containers %s (%s%s)", len(fs), routineChecks[check], strings.Join(shown, ", "), more),
			Detail:   fs[0].Detail + "\n\nAffected containers:\n" + lines.String(),
			Fix:      fix,
			Evidence: map[string]any{"containers": names},
		}})
	}
	return out
}

// containerFromSubject extracts NAME from "docker:container/NAME:check".
func containerFromSubject(s string) string {
	s = strings.TrimPrefix(s, "docker:container/")
	if i := strings.LastIndex(s, ":"); i >= 0 {
		s = s[:i]
	}
	return s
}

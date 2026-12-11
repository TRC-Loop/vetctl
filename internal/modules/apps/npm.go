// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package apps

import (
	"fmt"
	"path"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/TRC-Loop/vetctl/internal/config"
	"github.com/TRC-Loop/vetctl/internal/docker"
	"github.com/TRC-Loop/vetctl/internal/finding"
)

const npmDocs = "https://nginxproxymanager.com/"

// npmFacts is what the Nginx Proxy Manager checks look at.
type npmFacts struct {
	Container    docker.ContainerJSON
	ImageCreated time.Time
	ProxyHosts   map[string]string // conf path -> content
	// ReadCert reads a certificate file from the container (may be nil).
	ReadCert func(p string) ([]byte, error)
}

// npmHost is one proxy host parsed from /data/nginx/proxy_host/N.conf.
type npmHost struct {
	File         string
	Names        []string
	SSLCert      string
	ForceSSL     bool
	HSTS         bool
	BlockExploit bool
	Access       bool
}

var adminWords = []string{"admin", "portainer", "proxmox", "pve", "grafana", "npm", "dashboard", "cockpit", "webmin", "phpmyadmin", "pgadmin", "adminer", "traefik", "kibana", "prometheus", "unifi", "router"}

func (h npmHost) label() string {
	if len(h.Names) > 0 {
		return h.Names[0]
	}
	return path.Base(h.File)
}

func (h npmHost) adminish() bool {
	for _, n := range h.Names {
		ln := strings.ToLower(n)
		for _, w := range adminWords {
			if strings.Contains(ln, w) {
				return true
			}
		}
	}
	return false
}

// parseNPMHosts parses generated proxy host configs.
func parseNPMHosts(files map[string]string) []npmHost {
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	var out []npmHost
	for _, p := range paths {
		block, err := ParseNginx(p, files[p])
		if err != nil {
			continue
		}
		for _, srv := range find(block, "server") {
			h := npmHost{File: p}
			for _, sn := range find(srv.Block, "server_name") {
				h.Names = append(h.Names, sn.Args...)
			}
			walk(srv.Block, func(d *Directive, _ []*Directive) {
				switch d.Name {
				case "ssl_certificate":
					h.SSLCert = d.Arg(0)
				case "include":
					inc := d.Arg(0)
					switch {
					case strings.HasSuffix(inc, "force-ssl.conf"):
						h.ForceSSL = true
					case strings.HasSuffix(inc, "block-exploits.conf"):
						h.BlockExploit = true
					case strings.HasPrefix(inc, "/data/access/"):
						h.Access = true
					}
				case "add_header":
					if strings.EqualFold(d.Arg(0), "Strict-Transport-Security") {
						h.HSTS = true
					}
				case "auth_basic":
					if d.Arg(0) != "off" {
						h.Access = true
					}
				case "auth_basic_user_file", "auth_request":
					h.Access = true
				case "deny":
					if d.Arg(0) == "all" {
						h.Access = true
					}
				}
			})
			out = append(out, h)
		}
	}
	return out
}

// publicBinding reports whether a host binding listens on all interfaces.
func publicBinding(b docker.PortBinding) bool {
	return b.HostIP == "" || b.HostIP == "0.0.0.0" || b.HostIP == "::"
}

func analyzeNPM(f npmFacts, cfg config.AppNPM, now time.Time) results {
	var rs results
	c := f.Container
	name := containerName(c)
	ref := imageRef(c)
	who := "npm (" + name + ")"
	subj := func(check string) string { return "npm:" + name + ":" + check }

	// Admin UI on port 81.
	adminPublic := c.HostConfig.NetworkMode == "host"
	var bindings []string
	for _, key := range []string{"81/tcp", "81"} {
		for _, b := range append(c.NetworkSettings.Ports[key], c.HostConfig.PortBindings[key]...) {
			if b.HostPort == "" {
				continue
			}
			if publicBinding(b) {
				adminPublic = true
			}
			bindings = append(bindings, strings.TrimSpace(b.HostIP+":"+b.HostPort))
		}
	}
	slices.Sort(bindings)
	bindings = slices.Compact(bindings)
	if adminPublic && !cfg.AdminPublicOK {
		where := "the host network"
		if len(bindings) > 0 {
			where = strings.Join(bindings, ", ")
		}
		rs.find(finding.Finding{
			Check: "npm.admin_public", Subject: subj("admin_public"), Severity: finding.High,
			Title: who + ": admin UI (port 81) published on all interfaces",
			Detail: "The Nginx Proxy Manager admin interface is published on " + where + ". It controls every proxy host and certificate, " +
				"and fresh installs start with well known default credentials. Reach it through an SSH tunnel or VPN instead, " +
				"or set apps.npm.admin_public_ok if a firewall in front of the host already restricts it.",
			Fix: &finding.Fix{
				Note:     "Bind the admin port to localhost in your compose file and use an SSH tunnel (ssh -L 8181:127.0.0.1:81 host):",
				Diff:     "  ports:\n    - \"80:80\"\n    - \"443:443\"\n-   - \"81:81\"\n+   - \"127.0.0.1:81:81\"",
				Commands: []string{"docker compose up -d " + name},
			},
			References: []string{npmDocs + "setup/"},
		})
	} else {
		rs.pass("npm.admin_public", who+": admin UI not published publicly")
	}

	// Image freshness.
	tag := imageTag(ref)
	old := !f.ImageCreated.IsZero() && now.Sub(f.ImageCreated) > 90*24*time.Hour
	if old || tag == "latest" {
		detail := "Nginx Proxy Manager faces the internet and bundles nginx, OpenResty and certbot; keeping it current matters."
		if old {
			detail = fmt.Sprintf("The image was built %s (%d days ago). ", f.ImageCreated.Format("2006-01-02"), int(now.Sub(f.ImageCreated).Hours()/24)) + detail
		}
		if tag == "latest" {
			detail += " The :latest tag hides which version runs; pin a release tag so updates are deliberate."
		}
		title := who + ": image may be outdated (" + ref + ")"
		if old {
			title = fmt.Sprintf("%s: image is %d days old", who, int(now.Sub(f.ImageCreated).Hours()/24))
		}
		rs.find(finding.Finding{
			Check: "npm.outdated", Subject: subj("outdated"), Severity: finding.Medium,
			Title:  title,
			Detail: detail,
			Fix: &finding.Fix{
				Diff:     fmt.Sprintf("- image: %s\n+ image: jc21/nginx-proxy-manager:<release>", ref),
				Commands: []string{"docker compose pull " + name, "docker compose up -d " + name},
			},
			References: []string{"https://github.com/NginxProxyManager/nginx-proxy-manager/releases"},
		})
	} else {
		rs.pass("npm.outdated", who+": image is recent and pinned")
	}

	// Proxy hosts.
	hosts := parseNPMHosts(f.ProxyHosts)
	certs := map[string][]string{}
	for _, h := range hosts {
		l := h.label()
		hs := func(check string) string { return "npm:" + name + ":" + l + ":" + check }
		edit := &finding.Fix{Note: "In the Nginx Proxy Manager admin UI, edit the proxy host " + l + " and open the SSL tab."}
		if h.SSLCert == "" {
			rs.find(finding.Finding{
				Check: "npm.no_ssl", Subject: hs("no_ssl"), Severity: finding.Medium,
				Title:  who + ": proxy host " + l + " has no SSL certificate",
				Detail: "Traffic to " + strings.Join(h.Names, ", ") + " is served over plain HTTP, including any logins.",
				Fix:    &finding.Fix{Note: "Edit the proxy host " + l + ", SSL tab: request a new Let's Encrypt certificate and enable Force SSL and HSTS."},
			})
		} else {
			certs[h.SSLCert] = append(certs[h.SSLCert], l)
			if !h.ForceSSL {
				rs.find(finding.Finding{
					Check: "npm.force_ssl", Subject: hs("force_ssl"), Severity: finding.Medium,
					Title:  who + ": proxy host " + l + " does not force SSL",
					Detail: "The host also answers on plain HTTP instead of redirecting to HTTPS.",
					Fix:    &finding.Fix{Note: edit.Note + " Enable \"Force SSL\"."},
				})
			} else {
				rs.pass("npm.force_ssl", who+": "+l+" forces SSL")
			}
			if !h.HSTS {
				rs.find(finding.Finding{
					Check: "npm.hsts", Subject: hs("hsts"), Severity: finding.Low,
					Title:  who + ": proxy host " + l + " has HSTS disabled",
					Detail: "Without HSTS, browsers can be downgraded to plain HTTP on first contact.",
					Fix:    &finding.Fix{Note: edit.Note + " Enable \"HSTS Enabled\"."},
				})
			}
		}
		if !h.BlockExploit {
			rs.find(finding.Finding{
				Check: "npm.block_exploits", Subject: hs("block_exploits"), Severity: finding.Low,
				Title: who + ": proxy host " + l + " does not block common exploits",
				Fix:   &finding.Fix{Note: "Edit the proxy host " + l + ", Details tab: enable \"Block Common Exploits\"."},
			})
		}
		if h.adminish() && !h.Access {
			rs.find(finding.Finding{
				Check: "npm.access_list", Subject: hs("access_list"), Severity: finding.Medium,
				Title: who + ": admin interface " + l + " has no access list",
				Detail: "The name suggests an administration interface, and it is reachable by anyone without an extra layer of protection. " +
					"Its own login may be the only barrier.",
				Fix: &finding.Fix{Note: "Create an access list (Access Lists menu) that allows your IP ranges or requires basic auth, " +
					"then select it on the proxy host " + l + "."},
				References: []string{npmDocs + "advanced-config/"},
			})
		}
	}
	if len(hosts) > 0 {
		rs.pass("npm.proxy_hosts", fmt.Sprintf("%s: %d proxy %s checked", who, len(hosts), plural(len(hosts), "host", "hosts")))
	}

	// Let's Encrypt certificates: NPM renews them itself, so an expiring
	// certificate means renewal is failing.
	paths := make([]string, 0, len(certs))
	for p := range certs {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		if f.ReadCert == nil {
			break
		}
		data, err := f.ReadCert(p)
		if err != nil {
			continue
		}
		cert, err := leafCert(data)
		if err != nil {
			continue
		}
		sev, msg := certExpiry(cert.NotAfter, now, 14)
		hostsFor := strings.Join(certs[p], ", ")
		if sev == finding.None {
			rs.pass("npm.certificate", who+": certificate for "+hostsFor+" "+msg)
			continue
		}
		detail := fmt.Sprintf("Certificate %s for %s %s.", p, hostsFor, msg)
		if strings.Contains(p, "/letsencrypt/") {
			detail += " Nginx Proxy Manager renews Let's Encrypt certificates automatically about 30 days before expiry, so renewal is failing. " +
				"Common causes: port 80 not reachable from the internet, DNS changes, or rate limits. Check /data/logs/letter-requests.log in the container."
		}
		rs.find(finding.Finding{
			Check: "npm.certificate", Subject: subj("cert:" + p), Severity: sev,
			Title:  fmt.Sprintf("%s: certificate for %s %s", who, truncList(certs[p], 2), msg),
			Detail: detail,
			Fix: &finding.Fix{
				Note:     "Renew the certificate in the admin UI (SSL Certificates, Renew Now) and check the logs:",
				Commands: []string{"docker logs --tail 100 " + name, "docker exec " + name + " tail -n 50 /data/logs/letsencrypt-requests.log"},
			},
			Evidence: map[string]any{"not_after": cert.NotAfter.Format(time.RFC3339), "issuer": cert.Issuer.CommonName},
		})
	}
	return rs
}

// checkNPM finds Nginx Proxy Manager containers and checks each.
func (st *run) checkNPM() int {
	env, r := st.env, st.r
	if st.api == nil {
		if env.Opts.Wants("npm") && len(env.Opts.Targets) > 0 {
			r.Info("npm: Docker not available")
		}
		return 0
	}
	list := st.containers(isNPMImage)
	if len(list) == 0 {
		if len(env.Opts.Targets) > 0 {
			r.Info("Nginx Proxy Manager container not found")
		}
		return 0
	}
	cfg := env.Config.Apps.NPM
	for _, c := range list {
		id := c.ID
		f := npmFacts{
			Container:    c,
			ImageCreated: st.imageCreated(c),
			ReadCert: func(p string) ([]byte, error) {
				return st.api.ReadFile(st.ctx, id, p, 1<<20)
			},
		}
		f.ProxyHosts = st.npmProxyHosts(c, cfg)
		r.Info("nginx proxy manager (%s): %d proxy hosts", containerName(c), len(parseNPMHosts(f.ProxyHosts)))
		emit(r, analyzeNPM(f, cfg, st.now))
		st.containerPosture(c)
	}
	return len(list)
}

// containerPosture runs the Docker container checks for c when the Docker
// checks did not already cover it, e.g. for "vetctl scan npm" or "scan nginx".
func (st *run) containerPosture(c docker.ContainerJSON) {
	o := st.env.Opts
	if o.Wants("docker") && st.env.Config.Apps.Docker.Enabled {
		return
	}
	if st.posture == nil {
		st.posture = map[string]bool{}
	}
	if st.posture[c.ID] {
		return
	}
	st.posture[c.ID] = true
	emit(st.r, analyzeContainer(c, st.imageCreated(c), st.env.Config.Apps.Docker, st.now))
}

// npmProxyHosts reads the generated proxy host configs from the container,
// falling back to the host side of the /data volume.
func (st *run) npmProxyHosts(c docker.ContainerJSON, cfg config.AppNPM) map[string]string {
	out := map[string]string{}
	keep := func(p string) bool { return strings.HasSuffix(p, ".conf") }
	if raw, err := st.api.ReadFiles(st.ctx, c.ID, "/data/nginx/proxy_host", 1<<20, keep); err == nil && len(raw) > 0 {
		for p, b := range raw {
			out[p] = string(b)
		}
		return out
	}
	dirs := slices.Clone(cfg.DataDirs)
	for _, m := range c.Mounts {
		if m.Destination == "/data" {
			dirs = append(dirs, m.Source)
		}
	}
	for _, d := range dirs {
		files, _ := st.env.FS.Glob(path.Join(d, "nginx/proxy_host/*.conf"))
		for _, p := range files {
			if b, err := st.env.FS.ReadFile(p); err == nil {
				out["/data/nginx/proxy_host/"+path.Base(p)] = string(b)
			}
		}
		if len(out) > 0 {
			break
		}
	}
	return out
}

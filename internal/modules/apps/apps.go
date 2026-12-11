// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

// Package apps checks specific software in depth: Docker, nginx, Apache
// and Nginx Proxy Manager, on the host and inside containers.
package apps

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/TRC-Loop/vetctl/internal/docker"
	"github.com/TRC-Loop/vetctl/internal/finding"
	"github.com/TRC-Loop/vetctl/internal/scan"
)

// Module implements scan.Module.
type Module struct{}

// New returns the module.
func New() *Module { return &Module{} }

func (*Module) Name() string          { return "apps" }
func (*Module) Description() string   { return "Docker, nginx, Apache and Nginx Proxy Manager in depth" }
func (*Module) SupportsTargets() bool { return true }

// dockerAPI is the part of the Docker client the checks use; tests fake it.
type dockerAPI interface {
	Exec(ctx context.Context, id string, cmd ...string) (stdout, stderr []byte, exit int, err error)
	ReadFile(ctx context.Context, id, path string, max int64) ([]byte, error)
	ReadFiles(ctx context.Context, id, path string, max int64, keep func(string) bool) (map[string][]byte, error)
	Info(ctx context.Context) (*docker.Info, error)
}

// result is a passed check or a finding, produced by pure check functions.
type result struct {
	pass  bool
	check string
	title string
	f     finding.Finding
}

type results []result

func (rs *results) pass(check, title string) {
	*rs = append(*rs, result{pass: true, check: check, title: title})
}

func (rs *results) find(f finding.Finding) {
	*rs = append(*rs, result{f: f})
}

// findings returns only the findings (for tests).
func (rs results) findings() []finding.Finding {
	var out []finding.Finding
	for _, r := range rs {
		if !r.pass {
			out = append(out, r.f)
		}
	}
	return out
}

func emit(r *scan.Reporter, rs results) {
	r.AddTotal(len(rs))
	for _, x := range rs {
		if x.pass {
			r.Pass(x.check, x.title)
		} else {
			r.Find(x.f)
		}
	}
}

// run carries what every app check needs during one scan.
type run struct {
	ctx  context.Context
	env  *scan.Env
	r    *scan.Reporter
	now  time.Time
	api  dockerAPI
	snap *docker.Snapshot
	// posture records containers whose Docker checks already ran.
	posture map[string]bool
}

func (m *Module) Run(ctx context.Context, env *scan.Env, r *scan.Reporter) error {
	now := time.Now()
	if env.Now != nil {
		now = env.Now()
	}
	st := &run{ctx: ctx, env: env, r: r, now: now}

	cfg := env.Config.Apps
	opts := env.Opts
	needDocker := (cfg.Docker.Enabled && opts.Wants("docker")) ||
		(cfg.Nginx.Enabled && cfg.Nginx.Containers && opts.Wants("nginx")) ||
		(cfg.Apache.Enabled && cfg.Apache.Containers && opts.Wants("apache")) ||
		(cfg.NPM.Enabled && opts.Wants("npm"))
	if needDocker {
		if c, err := docker.Shared(env); err == nil {
			snap, err := docker.SharedSnapshot(ctx, env)
			if err != nil {
				r.Warn("docker: %v", err)
			} else {
				st.api, st.snap = c, snap
			}
		} else if !errors.Is(err, docker.ErrUnavailable) {
			r.Warn("docker: %v", err)
		}
	}

	found := 0
	if cfg.Docker.Enabled && opts.Wants("docker") {
		found += st.checkDocker()
	}
	if cfg.NPM.Enabled && opts.Wants("npm") {
		found += st.checkNPM()
	}
	if cfg.Nginx.Enabled && (opts.Wants("nginx") || opts.Wants("npm")) {
		found += st.checkNginx()
	}
	if cfg.Apache.Enabled && opts.Wants("apache") {
		found += st.checkApache()
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if found == 0 {
		return scan.Skip("no Docker, nginx, Apache or Nginx Proxy Manager found")
	}
	return nil
}

// containerName returns the name of a container without the leading slash.
func containerName(c docker.ContainerJSON) string {
	if n := c.ContainerName(); n != "" {
		return n
	}
	if len(c.ID) >= 12 {
		return c.ID[:12]
	}
	return c.ID
}

// imageRef returns the image reference a container was started from.
func imageRef(c docker.ContainerJSON) string {
	if c.Config.Image != "" {
		return c.Config.Image
	}
	return c.Image
}

// imageMatches reports whether an image reference contains any of the
// given repository name fragments (case insensitive, registry ignored).
func imageMatches(ref string, names ...string) bool {
	ref = strings.ToLower(ref)
	if i := strings.Index(ref, "@"); i >= 0 {
		ref = ref[:i]
	}
	repo := ref
	if i := strings.LastIndex(repo, ":"); i > strings.LastIndex(repo, "/") {
		repo = repo[:i]
	}
	for _, n := range names {
		if strings.Contains(repo, n) {
			return true
		}
	}
	return false
}

// isNPMImage reports whether ref is Nginx Proxy Manager.
func isNPMImage(ref string) bool { return imageMatches(ref, "nginx-proxy-manager") }

// imageTag returns the tag of an image reference ("latest" when absent,
// "" when pinned by digest only).
func imageTag(ref string) string {
	if i := strings.Index(ref, "@"); i >= 0 {
		before := ref[:i]
		if j := strings.LastIndex(before, ":"); j > strings.LastIndex(before, "/") {
			return before[j+1:]
		}
		return ""
	}
	if j := strings.LastIndex(ref, ":"); j > strings.LastIndex(ref, "/") {
		return ref[j+1:]
	}
	return "latest"
}

// imageCreated finds the creation time of a container's image.
func (st *run) imageCreated(c docker.ContainerJSON) time.Time {
	if st.snap == nil {
		return time.Time{}
	}
	for _, img := range st.snap.Images {
		if img.ID == c.Image && img.Created > 0 {
			return time.Unix(img.Created, 0)
		}
	}
	return time.Time{}
}

// containers returns running containers whose image matches pred.
func (st *run) containers(pred func(ref string) bool) []docker.ContainerJSON {
	if st.snap == nil {
		return nil
	}
	var out []docker.ContainerJSON
	for _, c := range st.snap.Containers {
		if pred(imageRef(c)) {
			out = append(out, c)
		}
	}
	return out
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

func truncList(items []string, n int) string {
	if len(items) <= n {
		return strings.Join(items, ", ")
	}
	return strings.Join(items[:n], ", ") + ", ..."
}

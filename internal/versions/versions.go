// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

// Package versions builds the software inventory behind `vetctl versions`:
// OS packages, application dependencies and Docker images, optionally with
// available updates and known vulnerabilities, and exports it as JSON, CSV,
// CycloneDX or SPDX.
package versions

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/TRC-Loop/vetctl/internal/config"
	"github.com/TRC-Loop/vetctl/internal/docker"
	"github.com/TRC-Loop/vetctl/internal/host"
	"github.com/TRC-Loop/vetctl/internal/inventory"
	"github.com/TRC-Loop/vetctl/internal/report"
	"github.com/TRC-Loop/vetctl/internal/scan"
	"github.com/TRC-Loop/vetctl/internal/sysx"
)

// Item kinds.
const (
	KindOS          = "os"        // OS package on the host
	KindApp         = "app"       // dependency from a lock file on the host
	KindImage       = "image"     // Docker image
	KindImagePkg    = "image-os"  // OS package inside an image (--docker-deep)
	KindImageAppDep = "image-app" // app dependency inside an image (--docker-deep)
)

// Item is one piece of software.
type Item struct {
	Kind      string   `json:"kind"`
	Name      string   `json:"name"`
	Version   string   `json:"version"`
	Arch      string   `json:"arch,omitempty"`
	Manager   string   `json:"manager,omitempty"`   // dpkg, rpm, apk, pacman, docker
	Ecosystem string   `json:"ecosystem,omitempty"` // OSV ecosystem
	Source    string   `json:"source,omitempty"`    // lock file or image the item was found in
	PURL      string   `json:"purl"`
	Update    string   `json:"update,omitempty"` // newer version or digest available
	Vulns     []string `json:"vulns,omitempty"`  // OSV / CVE IDs

	srcName string // source package for OSV lookups (Debian)
	digests []string
}

// Inventory is the full export.
type Inventory struct {
	Schema    int       `json:"schema"`
	Generated time.Time `json:"generated"`
	Host      host.Info `json:"host"`
	Items     []Item    `json:"items"`
	Checked   Checked   `json:"checked"`
	Warnings  []string  `json:"warnings,omitempty"`
}

// Checked records which enrichments ran.
type Checked struct {
	Updates bool `json:"updates"`
	Vulns   bool `json:"vulns"`
	Deep    bool `json:"docker_deep"`
}

// Options control what is collected.
type Options struct {
	DockerDeep bool
	Updates    bool
	Vulns      bool
	Refresh    bool // refresh the package index (only with index_mode = flag)
	Offline    bool
}

// NewEnv builds a scan environment for inventory collection, like a scan
// does, without running modules.
func NewEnv(ctx context.Context, cfg *config.Config, opts scan.Options, client *http.Client) *scan.Env {
	runner := sysx.ExecRunner{Timeout: cfg.General.CommandTimeout.Duration}
	fsys := sysx.FS{Root: "/"}
	return &scan.Env{
		Config:  cfg,
		Host:    host.Detect(ctx, fsys, runner),
		FS:      fsys,
		Run:     runner,
		Opts:    opts,
		HTTP:    client,
		Now:     time.Now,
		Debugf:  func(string, ...any) {},
		History: func(int) []*report.Report { return nil },
	}
}

// Collect gathers the inventory. Errors in one source become warnings so
// the rest is still exported.
func Collect(ctx context.Context, env *scan.Env, opts Options) (*Inventory, error) {
	inv := &Inventory{Schema: 1, Generated: env.Now().UTC(), Host: env.Host, Checked: Checked{Deep: opts.DockerDeep}}
	warn := func(format string, args ...any) { inv.Warnings = append(inv.Warnings, fmt.Sprintf(format, args...)) }

	pkgs, err := inventory.OSPackages(ctx, env)
	if err != nil {
		warn("os packages: %v", err)
	}
	for _, p := range pkgs {
		inv.Items = append(inv.Items, osItem(KindOS, p, env.Host.OS, ""))
	}

	deps, err := inventory.AppDependencies(ctx, env)
	if err != nil {
		warn("app dependencies: %v", err)
	}
	for _, d := range deps {
		inv.Items = append(inv.Items, depItem(KindApp, d, d.File))
	}

	if c, err := docker.Shared(env); err == nil {
		images, err := c.Images(ctx)
		if err != nil {
			warn("docker images: %v", err)
		}
		for _, im := range images {
			inv.Items = append(inv.Items, imageItems(im)...)
		}
		if opts.DockerDeep {
			deep, err := inventory.DockerImages(ctx, env)
			if err != nil {
				warn("docker deep: %v", err)
			}
			for _, ii := range deep {
				distro := parseDistro(ii.Distro)
				for _, p := range ii.Packages {
					inv.Items = append(inv.Items, osItem(KindImagePkg, p, distro, ii.Image))
				}
				for _, d := range ii.Dependencies {
					inv.Items = append(inv.Items, depItem(KindImageAppDep, d, ii.Image+":"+d.File))
				}
				if ii.Note != "" {
					warn("%s: %s", ii.Image, ii.Note)
				}
			}
		}
	} else if !errors.Is(err, docker.ErrUnavailable) {
		warn("docker: %v", err)
	}

	if opts.Updates {
		inv.Checked.Updates = true
		if err := checkOSUpdates(ctx, env, inv, opts, warn); err != nil {
			warn("os updates: %v", err)
		}
		if !opts.Offline {
			checkImageUpdates(ctx, env, inv, warn)
		}
	}
	if opts.Vulns {
		inv.Checked.Vulns = true
		if err := checkVulns(ctx, env, inv); err != nil {
			warn("vulnerabilities: %v", err)
		}
	}
	if inv.Items == nil {
		inv.Items = []Item{}
	}
	return inv, nil
}

func osItem(kind string, p inventory.Package, os host.OS, source string) Item {
	return Item{
		Kind: kind, Name: p.Name, Version: p.Version, Arch: p.Arch,
		Manager: p.Manager, Ecosystem: p.Ecosystem, Source: source,
		PURL: osPURL(p, os), srcName: p.SourceName,
	}
}

func depItem(kind string, d inventory.Dependency, source string) Item {
	return Item{Kind: kind, Name: d.Name, Version: d.Version, Ecosystem: d.Ecosystem, Source: source, PURL: depPURL(d)}
}

func imageItems(im docker.Image) []Item {
	if len(im.RepoTags) == 0 || (len(im.RepoTags) == 1 && im.RepoTags[0] == "<none>:<none>") {
		id := strings.TrimPrefix(im.ID, "sha256:")
		return []Item{{Kind: KindImage, Name: "<untagged>", Version: "sha256:" + id[:min(12, len(id))], Manager: "docker",
			PURL: "pkg:docker/untagged@" + im.ID, digests: im.RepoDigests}}
	}
	var out []Item
	for _, tag := range im.RepoTags {
		ref := ParseRef(tag)
		out = append(out, Item{
			Kind: KindImage, Name: ref.Display(), Version: ref.Tag, Manager: "docker",
			PURL: imagePURL(ref, im.ID), digests: im.RepoDigests,
		})
	}
	return out
}

// parseDistro turns "alpine 3.20" into a host.OS for purls.
func parseDistro(s string) host.OS {
	id, ver, _ := strings.Cut(strings.TrimSpace(s), " ")
	return host.ParseOSRelease("ID=" + id + "\nVERSION_ID=" + ver + "\n")
}

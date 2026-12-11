// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

// Package inventory collects installed software: OS packages, application
// dependencies, file ownership and packages inside Docker images.
package inventory

import (
	"context"
	"strings"

	"github.com/TRC-Loop/vetctl/internal/scan"
)

// Package is an installed OS package.
type Package struct {
	Name          string `json:"name"`
	Version       string `json:"version"`
	Arch          string `json:"arch,omitempty"`
	SourceName    string `json:"source_name,omitempty"`    // dpkg source package, rpm source rpm name
	SourceVersion string `json:"source_version,omitempty"` // dpkg source version
	Manager       string `json:"manager"`                  // dpkg, rpm, apk, pacman
	// Ecosystem is the OSV ecosystem, e.g. "Debian:12", "Ubuntu:24.04:LTS",
	// "Alpine:v3.20", "Rocky Linux:9", "AlmaLinux:9", "Red Hat". Empty when
	// OSV has no data for the distribution (Arch uses its own tracker).
	Ecosystem string `json:"ecosystem,omitempty"`
	// Origin is the repository or "foreign" for packages not from a sync
	// repo (AUR, manually installed .deb or .rpm).
	Origin string `json:"origin,omitempty"`
}

// Dependency is an application dependency found in a lock file.
type Dependency struct {
	Name      string `json:"name"`
	Version   string `json:"version"`
	Ecosystem string `json:"ecosystem"` // OSV ecosystem: Go, npm, PyPI, crates.io
	File      string `json:"file"`      // lock file it was found in
}

// ImageInventory is what --docker-deep found inside one image.
type ImageInventory struct {
	Image        string       `json:"image"` // first repo tag or ID
	ImageID      string       `json:"image_id"`
	Distro       string       `json:"distro,omitempty"` // os-release ID and VERSION_ID, e.g. "alpine 3.20"
	Packages     []Package    `json:"packages"`
	Dependencies []Dependency `json:"dependencies"`
	Note         string       `json:"note,omitempty"` // e.g. "rpm database not supported"
}

// Owners maps files to the package that installed them.
type Owners struct {
	files map[string]string
	// Complete is false when the package manager's file lists could not be
	// read fully; unowned files are then not reliable.
	Complete bool
}

// NewOwners builds an index from a path to package map (for tests and images).
func NewOwners(files map[string]string) *Owners { return &Owners{files: files, Complete: true} }

// Len returns the number of indexed files.
func (o *Owners) Len() int {
	if o == nil {
		return 0
	}
	return len(o.files)
}

// Owner returns the package owning path. On merged /usr systems the
// package may list /bin/x while the process maps /usr/bin/x (or the other
// way round), so both spellings are tried.
func (o *Owners) Owner(path string) (string, bool) {
	if o == nil {
		return "", false
	}
	if p, ok := o.files[path]; ok {
		return p, true
	}
	for _, d := range []string{"/bin/", "/sbin/", "/lib/", "/lib64/", "/lib32/"} {
		if rest, ok := strings.CutPrefix(path, "/usr"+d); ok {
			if p, ok := o.files[d+rest]; ok {
				return p, true
			}
		}
		if rest, ok := strings.CutPrefix(path, d); ok {
			if p, ok := o.files["/usr"+d+rest]; ok {
				return p, true
			}
		}
	}
	return "", false
}

// OSPackages returns the installed OS packages, computed once per scan.
func OSPackages(ctx context.Context, env *scan.Env) ([]Package, error) {
	v, err := env.Memo("inventory.packages", func() (any, error) {
		return readOSPackages(ctx, env.FS, env.Run, env.Host.OS)
	})
	if err != nil {
		return nil, err
	}
	return v.([]Package), nil
}

// AppDependencies returns dependencies from lock files in the filesystem
// scope (go.sum, package-lock.json, requirements.txt, Cargo.lock), once per scan.
func AppDependencies(ctx context.Context, env *scan.Env) ([]Dependency, error) {
	v, err := env.Memo("inventory.appdeps", func() (any, error) {
		return scanAppDependencies(ctx, env)
	})
	if err != nil {
		return nil, err
	}
	return v.([]Dependency), nil
}

// FileOwners returns the file to package index, once per scan.
func FileOwners(ctx context.Context, env *scan.Env) (*Owners, error) {
	v, err := env.Memo("inventory.owners", func() (any, error) {
		return readOwners(ctx, env.FS, env.Run)
	})
	if err != nil {
		return nil, err
	}
	return v.(*Owners), nil
}

// DockerImages returns packages inside every local image (--docker-deep).
// With software targets only matching images are exported.
func DockerImages(ctx context.Context, env *scan.Env) ([]ImageInventory, error) {
	v, err := env.Memo("inventory.images", func() (any, error) {
		return scanDockerImages(ctx, env)
	})
	if err != nil {
		return nil, err
	}
	return v.([]ImageInventory), nil
}

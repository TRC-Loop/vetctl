// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package inventory

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"sort"
	"strings"

	"github.com/TRC-Loop/vetctl/internal/docker"
	"github.com/TRC-Loop/vetctl/internal/host"
	"github.com/TRC-Loop/vetctl/internal/scan"
)

// maxImageFile limits how much of one file is read out of an image layer.
const maxImageFile = 64 << 20

var rpmDBFiles = map[string]bool{
	"var/lib/rpm/rpmdb.sqlite":          true,
	"var/lib/rpm/Packages":              true,
	"var/lib/rpm/Packages.db":           true,
	"usr/lib/sysimage/rpm/rpmdb.sqlite": true,
	"usr/lib/sysimage/rpm/Packages.db":  true,
}

// imageFileWanted reports whether a path inside an image (no leading
// slash) is needed for the inventory.
func imageFileWanted(p string) bool {
	switch p {
	case "var/lib/dpkg/status", "lib/apk/db/installed", "etc/os-release", "usr/lib/os-release":
		return true
	}
	if rpmDBFiles[p] {
		return true
	}
	if strings.HasPrefix(p, "var/lib/dpkg/status.d/") {
		return true
	}
	if strings.HasPrefix(p, "var/lib/pacman/local/") && strings.HasSuffix(p, "/desc") {
		return true
	}
	if !IsLockFile(path.Base(p)) {
		return false
	}
	for _, skip := range []string{"node_modules/", "/pkg/mod/", "site-packages/", "dist-packages/", ".cargo/registry/", "usr/share/", "/vendor/"} {
		if strings.Contains("/"+p, "/"+strings.TrimPrefix(skip, "/")) {
			return false
		}
	}
	return true
}

// layer holds the wanted files and deletions of one image layer.
type layer struct {
	files     map[string][]byte
	whiteouts []string
	opaque    []string
}

// readLayer parses one layer tarball (optionally gzip compressed). It
// returns nil when r is not a tar archive (image config, index files).
func readLayer(r io.Reader) (*layer, error) {
	br := bufio.NewReaderSize(r, 1<<16)
	var src io.Reader = br
	if magic, err := br.Peek(2); err == nil && magic[0] == 0x1f && magic[1] == 0x8b {
		gz, err := gzip.NewReader(br)
		if err != nil {
			return nil, nil
		}
		defer gz.Close()
		src = bufio.NewReaderSize(gz, 1<<16)
	}
	peek, ok := src.(*bufio.Reader)
	if !ok {
		return nil, nil
	}
	hdr, err := peek.Peek(512)
	if err != nil || string(hdr[257:262]) != "ustar" {
		return nil, nil
	}
	l := &layer{files: map[string][]byte{}}
	tr := tar.NewReader(peek)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return l, nil
		}
		if err != nil {
			return l, err
		}
		name := strings.TrimPrefix(path.Clean("/"+h.Name), "/")
		base := path.Base(name)
		if strings.HasPrefix(base, ".wh.") {
			dir := path.Dir(name)
			if dir == "." {
				dir = ""
			}
			if base == ".wh..wh..opq" {
				l.opaque = append(l.opaque, dir)
			} else {
				l.whiteouts = append(l.whiteouts, path.Join(dir, strings.TrimPrefix(base, ".wh.")))
			}
			continue
		}
		if h.Typeflag != tar.TypeReg || !imageFileWanted(name) {
			continue
		}
		b, err := io.ReadAll(io.LimitReader(tr, maxImageFile))
		if err != nil {
			return l, err
		}
		l.files[name] = b
	}
}

// flatten applies layers in order and returns the resulting files.
func flatten(layers []*layer) map[string][]byte {
	out := map[string][]byte{}
	under := func(p, dir string) bool { return dir == "" || p == dir || strings.HasPrefix(p, dir+"/") }
	for _, l := range layers {
		if l == nil {
			continue
		}
		for _, d := range l.opaque {
			for p := range out {
				if p != d && under(p, d) {
					delete(out, p)
				}
			}
		}
		for _, w := range l.whiteouts {
			for p := range out {
				if under(p, w) {
					delete(out, p)
				}
			}
		}
		for p, b := range l.files {
			out[p] = b
		}
	}
	return out
}

// ReadImageArchive reads a `docker save` archive and returns the files the
// inventory needs, with layers applied in manifest order.
func ReadImageArchive(r io.Reader) (map[string][]byte, error) {
	tr := tar.NewReader(r)
	byName := map[string]*layer{}
	var order []string
	var manifest []struct {
		Layers []string `json:"Layers"`
	}
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		if h.Name == "manifest.json" {
			if err := json.NewDecoder(tr).Decode(&manifest); err != nil {
				return nil, fmt.Errorf("manifest.json: %w", err)
			}
			continue
		}
		if strings.HasSuffix(h.Name, ".json") || h.Size < 1024 {
			continue
		}
		l, err := readLayer(tr)
		if err != nil {
			return nil, fmt.Errorf("layer %s: %w", h.Name, err)
		}
		if l != nil {
			byName[h.Name] = l
			order = append(order, h.Name)
		}
	}
	var layers []*layer
	if len(manifest) > 0 && len(manifest[0].Layers) > 0 {
		for _, n := range manifest[0].Layers {
			layers = append(layers, byName[n])
		}
	} else {
		for _, n := range order {
			layers = append(layers, byName[n])
		}
	}
	return flatten(layers), nil
}

// InventoryFromFiles turns the flattened image files into an inventory.
func InventoryFromFiles(files map[string][]byte) ImageInventory {
	inv := ImageInventory{}
	osr := files["etc/os-release"]
	if osr == nil {
		osr = files["usr/lib/os-release"]
	}
	o := host.ParseOSRelease(string(osr))
	if o.ID != "" {
		inv.Distro = strings.TrimSpace(o.ID + " " + o.VersionID)
	}
	eco := Ecosystem(o)
	var pkgs []Package
	if b, ok := files["var/lib/dpkg/status"]; ok {
		pkgs = append(pkgs, ParseDpkgStatus(string(b))...)
	}
	var lockFiles = map[string][]byte{}
	var names []string
	for p := range files {
		names = append(names, p)
	}
	sort.Strings(names)
	rpm := false
	for _, p := range names {
		b := files[p]
		switch {
		case strings.HasPrefix(p, "var/lib/dpkg/status.d/"):
			pkgs = append(pkgs, ParseDpkgStatus(string(b))...)
		case p == "lib/apk/db/installed":
			ap, _ := ParseApkInstalled(string(b))
			pkgs = append(pkgs, ap...)
		case strings.HasPrefix(p, "var/lib/pacman/local/"):
			if pk := ParsePacmanDesc(string(b)); pk.Name != "" {
				pkgs = append(pkgs, pk)
			}
		case rpmDBFiles[p]:
			rpm = true
		case IsLockFile(path.Base(p)):
			lockFiles["/"+p] = b
		}
	}
	if rpm && len(pkgs) == 0 {
		inv.Note = "rpm package database inside images is not supported yet; only app dependencies were checked"
	}
	for i := range pkgs {
		pkgs[i].Ecosystem = eco
	}
	inv.Packages = pkgs
	inv.Dependencies = ParseLockFiles(lockFiles)
	return inv
}

// imageName returns a readable name for an image.
func imageName(img docker.Image) string {
	for _, t := range img.RepoTags {
		if t != "<none>:<none>" {
			return t
		}
	}
	id := strings.TrimPrefix(img.ID, "sha256:")
	return id[:min(12, len(id))]
}

func scanDockerImages(ctx context.Context, env *scan.Env) ([]ImageInventory, error) {
	c, err := docker.Shared(env)
	if err != nil {
		return nil, err
	}
	images, err := c.Images(ctx)
	if err != nil {
		return nil, err
	}
	var out []ImageInventory
	for _, img := range images {
		if ctx.Err() != nil {
			return out, ctx.Err()
		}
		name := imageName(img)
		if !env.Opts.MatchesTarget(repoOf(name)) {
			continue
		}
		inv := ImageInventory{Image: name, ImageID: img.ID}
		rc, err := c.ExportImage(ctx, img.ID)
		if err != nil {
			inv.Note = "export failed: " + err.Error()
			out = append(out, inv)
			continue
		}
		files, err := ReadImageArchive(rc)
		rc.Close()
		if err != nil {
			inv.Note = "read failed: " + err.Error()
			out = append(out, inv)
			continue
		}
		got := InventoryFromFiles(files)
		got.Image, got.ImageID = name, img.ID
		for i := range got.Dependencies {
			got.Dependencies[i].File = name + ":" + got.Dependencies[i].File
		}
		out = append(out, got)
	}
	return out, nil
}

// repoOf strips the tag from an image reference: "nginx:1.27" -> "nginx".
func repoOf(ref string) string {
	if i := strings.LastIndex(ref, ":"); i > strings.LastIndex(ref, "/") {
		return ref[:i]
	}
	return ref
}

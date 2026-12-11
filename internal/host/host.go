// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

// Package host detects facts about the machine: distribution, kernel,
// architecture and virtualization.
package host

import (
	"bufio"
	"context"
	"os"
	"runtime"
	"slices"
	"strings"

	"github.com/TRC-Loop/vetctl/internal/sysx"
)

// Family groups distributions by package manager.
type Family string

const (
	FamilyDebian  Family = "debian"
	FamilyRHEL    Family = "rhel"
	FamilyAlpine  Family = "alpine"
	FamilyArch    Family = "arch"
	FamilyUnknown Family = "unknown"
)

// OS describes the distribution from /etc/os-release.
type OS struct {
	ID              string   `json:"id"`
	IDLike          []string `json:"id_like,omitempty"`
	Name            string   `json:"name"`
	PrettyName      string   `json:"pretty_name,omitempty"`
	VersionID       string   `json:"version_id,omitempty"`
	VersionCodename string   `json:"version_codename,omitempty"`
	Family          Family   `json:"family"`
}

// Info describes the host.
type Info struct {
	Hostname       string `json:"hostname"`
	OS             OS     `json:"os"`
	Kernel         string `json:"kernel"`
	Arch           string `json:"arch"`
	Virtualization string `json:"virtualization,omitempty"`
	Container      bool   `json:"container,omitempty"`
	Systemd        bool   `json:"systemd"`
}

// IsVM reports whether the host is a virtual machine or container.
func (i Info) IsVM() bool { return i.Virtualization != "" && i.Virtualization != "none" }

// Detect gathers host information.
func Detect(ctx context.Context, fsys sysx.FS, run sysx.Runner) Info {
	info := Info{Arch: runtime.GOARCH}
	info.Hostname, _ = os.Hostname()
	if h, err := fsys.ReadString("/etc/hostname"); err == nil && h != "" && fsys.Root != "/" && fsys.Root != "" {
		info.Hostname = h
	}
	info.OS = ParseOSRelease(readFirst(fsys, "/etc/os-release", "/usr/lib/os-release"))
	info.Kernel, _ = fsys.ReadString("/proc/sys/kernel/osrelease")
	info.Systemd = fsys.Exists("/run/systemd/system")
	info.Virtualization, info.Container = detectVirt(ctx, fsys, run)
	return info
}

func readFirst(fsys sysx.FS, paths ...string) string {
	for _, p := range paths {
		if b, err := fsys.ReadFile(p); err == nil {
			return string(b)
		}
	}
	return ""
}

// ParseOSRelease parses the os-release format.
func ParseOSRelease(data string) OS {
	var o OS
	sc := bufio.NewScanner(strings.NewReader(data))
	for sc.Scan() {
		k, v, ok := strings.Cut(strings.TrimSpace(sc.Text()), "=")
		if !ok || strings.HasPrefix(k, "#") {
			continue
		}
		v = strings.Trim(v, `"'`)
		switch k {
		case "ID":
			o.ID = strings.ToLower(v)
		case "ID_LIKE":
			o.IDLike = strings.Fields(strings.ToLower(v))
		case "NAME":
			o.Name = v
		case "PRETTY_NAME":
			o.PrettyName = v
		case "VERSION_ID":
			o.VersionID = v
		case "VERSION_CODENAME":
			o.VersionCodename = v
		}
	}
	o.Family = familyOf(o)
	return o
}

func familyOf(o OS) Family {
	ids := append([]string{o.ID}, o.IDLike...)
	has := func(names ...string) bool {
		for _, n := range names {
			if slices.Contains(ids, n) {
				return true
			}
		}
		return false
	}
	switch {
	case has("debian", "ubuntu"):
		return FamilyDebian
	case has("rhel", "fedora", "centos", "rocky", "almalinux", "ol", "amzn"):
		return FamilyRHEL
	case has("alpine"):
		return FamilyAlpine
	case has("arch", "archarm", "manjaro", "endeavouros"):
		return FamilyArch
	}
	return FamilyUnknown
}

func detectVirt(ctx context.Context, fsys sysx.FS, run sysx.Runner) (string, bool) {
	if res, err := run.Run(ctx, "systemd-detect-virt"); err == nil {
		v := strings.TrimSpace(string(res.Stdout))
		if v != "" && v != "none" {
			container := false
			if r2, err := run.Run(ctx, "systemd-detect-virt", "--container"); err == nil && r2.ExitCode == 0 {
				container = true
			}
			return v, container
		}
		if res.ExitCode == 0 || v == "none" {
			return "none", false
		}
	}
	if fsys.Exists("/.dockerenv") || fsys.Exists("/run/.containerenv") {
		return "container", true
	}
	if b, err := fsys.ReadFile("/proc/1/environ"); err == nil && strings.Contains(string(b), "container=") {
		return "container", true
	}
	for _, f := range []string{"/sys/class/dmi/id/product_name", "/sys/class/dmi/id/sys_vendor"} {
		v, _ := fsys.ReadString(f)
		lv := strings.ToLower(v)
		for _, hv := range []string{"kvm", "qemu", "vmware", "virtualbox", "xen", "hyper-v", "microsoft corporation", "bochs", "parallels", "openstack", "droplet", "hetzner", "google compute engine", "amazon ec2"} {
			if strings.Contains(lv, hv) {
				return strings.Fields(lv)[0], false
			}
		}
	}
	if b, err := fsys.ReadFile("/proc/cpuinfo"); err == nil && strings.Contains(string(b), " hypervisor") {
		return "vm", false
	}
	return "none", false
}

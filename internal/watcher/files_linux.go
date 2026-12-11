// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

//go:build linux

package watcher

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"

	"github.com/TRC-Loop/vetctl/internal/canary"
	"github.com/TRC-Loop/vetctl/internal/finding"
	"github.com/TRC-Loop/vetctl/internal/scan"
)

const maxWatches = 4000

type watchKind int

const (
	kindCanary watchKind = iota
	kindKeysDir
	kindCronDir
	kindCronFile
	kindSUIDDir
)

type watch struct {
	path string // host path
	kind watchKind
	user string
}

type inotify struct {
	fd      int
	watches map[int32]watch
	byPath  map[string]int32
}

func (n *inotify) add(real, host string, kind watchKind, user string, mask uint32) error {
	if _, ok := n.byPath[host]; ok {
		return nil
	}
	if len(n.watches) >= maxWatches {
		return errors.New("watch limit reached")
	}
	wd, err := unix.InotifyAddWatch(n.fd, real, mask)
	if err != nil {
		return err
	}
	n.watches[int32(wd)] = watch{path: host, kind: kind, user: user}
	n.byPath[host] = int32(wd)
	return nil
}

const (
	canaryMask = unix.IN_OPEN | unix.IN_ACCESS | unix.IN_MODIFY | unix.IN_ATTRIB | unix.IN_DELETE_SELF | unix.IN_MOVE_SELF
	dirMask    = unix.IN_CREATE | unix.IN_CLOSE_WRITE | unix.IN_MOVED_TO | unix.IN_DELETE | unix.IN_ATTRIB
	fileMask   = unix.IN_CLOSE_WRITE | unix.IN_ATTRIB | unix.IN_DELETE_SELF | unix.IN_MOVE_SELF
)

var cronDirs = []string{"/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly", "/var/spool/cron", "/var/spool/cron/crontabs"}

func (w *Watcher) watchFiles(ctx context.Context) error {
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		return fmt.Errorf("inotify: %w", err)
	}
	defer unix.Close(fd)
	n := &inotify{fd: fd, watches: map[int32]watch{}, byPath: map[string]int32{}}
	cfg := w.o.Config
	fsys := w.o.FS

	if cfg.Watcher.Canaries {
		entries, err := canary.Load(cfg.General.StateDir)
		if err != nil {
			w.log(scan.Warn, "canaries: %v", err)
		}
		for _, e := range entries {
			if err := n.add(fsys.Path(e.Path), e.Path, kindCanary, "", canaryMask); err != nil {
				w.log(scan.Warn, "watch canary %s: %v", e.Path, err)
			}
		}
		if len(entries) == 0 {
			w.log(scan.Info, "no canary files to watch (create them with: sudo vetctl canary create)")
		}
	}
	if cfg.Watcher.Drift {
		for _, u := range homes(fsys) {
			ssh := filepath.Join(u.home, ".ssh")
			if fsys.Exists(ssh) {
				_ = n.add(fsys.Path(ssh), ssh, kindKeysDir, u.name, dirMask)
			}
		}
		for _, d := range cronDirs {
			if fsys.Exists(d) {
				_ = n.add(fsys.Path(d), d, kindCronDir, "", dirMask)
			}
		}
		if fsys.Exists("/etc/crontab") {
			_ = n.add(fsys.Path("/etc/crontab"), "/etc/crontab", kindCronFile, "", fileMask)
		}
		for _, root := range suidRoots(cfg.Behaviour.SuspiciousDirs) {
			w.addTree(n, root)
		}
	}
	if len(n.watches) == 0 {
		return errors.New("nothing to watch (no canaries, home .ssh directories, cron or temp directories found)")
	}
	w.log(scan.Info, "watching %d paths", len(n.watches))

	buf := make([]byte, 64*1024)
	fds := []unix.PollFd{{Fd: int32(fd), Events: unix.POLLIN}}
	for ctx.Err() == nil {
		k, err := unix.Poll(fds, 500)
		if err != nil && !errors.Is(err, unix.EINTR) {
			return err
		}
		if k <= 0 {
			continue
		}
		nr, err := unix.Read(fd, buf)
		if err != nil {
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
				continue
			}
			return err
		}
		for off := 0; off+unix.SizeofInotifyEvent <= nr; {
			ev := (*unix.InotifyEvent)(unsafe.Pointer(&buf[off]))
			nameLen := int(ev.Len)
			name := ""
			if nameLen > 0 {
				name = strings.TrimRight(string(buf[off+unix.SizeofInotifyEvent:off+unix.SizeofInotifyEvent+nameLen]), "\x00")
			}
			off += unix.SizeofInotifyEvent + nameLen
			wt, ok := n.watches[ev.Wd]
			if !ok {
				continue
			}
			if ev.Mask&unix.IN_IGNORED != 0 {
				delete(n.watches, ev.Wd)
				delete(n.byPath, wt.path)
				// Editors replace files: re-add single file watches.
				if wt.kind == kindCronFile && fsys.Exists(wt.path) {
					_ = n.add(fsys.Path(wt.path), wt.path, wt.kind, "", fileMask)
				}
				continue
			}
			w.handle(ctx, n, wt, ev.Mask, name)
		}
	}
	return nil
}

// handle turns one inotify event into a finding.
func (w *Watcher) handle(ctx context.Context, n *inotify, wt watch, mask uint32, name string) {
	full := wt.path
	if name != "" {
		full = filepath.Join(wt.path, name)
	}
	switch wt.kind {
	case kindCanary:
		what := "opened"
		switch {
		case mask&(unix.IN_DELETE_SELF|unix.IN_MOVE_SELF) != 0:
			what = "deleted or moved"
		case mask&unix.IN_MODIFY != 0:
			what = "modified"
		case mask&unix.IN_ATTRIB != 0:
			what = "changed (metadata)"
		}
		w.Emit(ctx, finding.Finding{
			Check: "canary", Subject: wt.path, Severity: finding.Critical,
			Title:  fmt.Sprintf("canary file %s: %s", what, wt.path),
			Detail: fmt.Sprintf("The decoy file %s was just %s. Nothing legitimate should touch it; someone may be looking for credentials on this host.", wt.path, what),
			Fix: &finding.Fix{
				Note:     "Check who is logged in and which processes are running right now.",
				Commands: []string{"who -a", "ps auxf", "ss -tnp"},
			},
		})
	case kindKeysDir:
		if !strings.HasPrefix(name, "authorized_keys") || mask&(unix.IN_CLOSE_WRITE|unix.IN_MOVED_TO|unix.IN_CREATE) == 0 {
			return
		}
		w.Emit(ctx, finding.Finding{
			Check: "authorized_keys", Subject: full, Severity: finding.High,
			Title:  fmt.Sprintf("authorized_keys changed for %s", wt.user),
			Detail: fmt.Sprintf("%s was just written. If you did not add a key, an attacker may have added their own to keep access.", full),
			Fix:    &finding.Fix{Commands: []string{"ssh-keygen -lf " + full}},
		})
	case kindCronDir, kindCronFile:
		if mask&(unix.IN_CLOSE_WRITE|unix.IN_MOVED_TO|unix.IN_CREATE) == 0 || strings.HasPrefix(name, ".") || strings.HasSuffix(name, "~") {
			return
		}
		w.Emit(ctx, finding.Finding{
			Check: "cron", Subject: full, Severity: finding.Medium,
			Title:  "cron changed: " + full,
			Detail: fmt.Sprintf("%s was just created or changed. Cron is a common way to make malware persistent.", full),
			Fix:    &finding.Fix{Commands: []string{"cat " + full}},
		})
	case kindSUIDDir:
		if mask&unix.IN_ISDIR != 0 {
			if mask&(unix.IN_CREATE|unix.IN_MOVED_TO) != 0 {
				w.addTree(n, full)
			}
			return
		}
		if mask&(unix.IN_ATTRIB|unix.IN_CREATE|unix.IN_MOVED_TO|unix.IN_CLOSE_WRITE) == 0 {
			return
		}
		st, err := os.Lstat(w.o.FS.Path(full))
		if err != nil || !st.Mode().IsRegular() || st.Mode()&(fs.ModeSetuid|fs.ModeSetgid) == 0 {
			return
		}
		w.Emit(ctx, finding.Finding{
			Check: "suid", Subject: full, Severity: finding.High,
			Title:  "new SUID/SGID file " + full,
			Detail: fmt.Sprintf("%s just got the setuid or setgid bit (mode %s). Attackers drop SUID shells in writable directories to regain root.", full, st.Mode()),
			Fix:    &finding.Fix{Commands: []string{"ls -l " + full, "chmod u-s,g-s " + full}},
		})
	}
}

// addTree watches root and its subdirectories for SUID files.
func (w *Watcher) addTree(n *inotify, root string) {
	real := w.o.FS.Path(root)
	_ = filepath.WalkDir(real, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if !d.IsDir() {
			return nil
		}
		if err := n.add(p, w.o.FS.Rel(p), kindSUIDDir, "", dirMask|unix.IN_ONLYDIR); err != nil {
			if err.Error() == "watch limit reached" {
				return fs.SkipAll
			}
			return fs.SkipDir
		}
		return nil
	})
}

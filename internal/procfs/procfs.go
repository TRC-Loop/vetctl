// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

// Package procfs reads processes and sockets from /proc without external tools.
package procfs

import (
	"context"
	"net"

	"github.com/TRC-Loop/vetctl/internal/scan"
	"github.com/TRC-Loop/vetctl/internal/sysx"
)

// Process is one running process.
type Process struct {
	PID        int      `json:"pid"`
	PPID       int      `json:"ppid"`
	Comm       string   `json:"comm"`
	Exe        string   `json:"exe"`
	ExeDeleted bool     `json:"exe_deleted,omitempty"`
	Cmdline    []string `json:"cmdline,omitempty"`
	UID        int      `json:"uid"`
	// CPUTicks is utime+stime in clock ticks.
	CPUTicks uint64 `json:"-"`
	// Container is the container ID from the cgroup path, if any.
	Container string `json:"container,omitempty"`
}

// Socket is one TCP or UDP socket.
type Socket struct {
	Proto      string `json:"proto"` // tcp, tcp6, udp, udp6
	LocalIP    net.IP `json:"local_ip"`
	LocalPort  int    `json:"local_port"`
	RemoteIP   net.IP `json:"remote_ip,omitempty"`
	RemotePort int    `json:"remote_port,omitempty"`
	State      string `json:"state"` // LISTEN, ESTABLISHED, ...
	Inode      uint64 `json:"inode"`
	UID        int    `json:"uid"`
	PIDs       []int  `json:"pids,omitempty"`
}

// Public reports whether the socket listens on all interfaces or a non
// loopback address.
func (s Socket) Public() bool { return false }

// Mapping is one file mapped into a process.
type Mapping struct {
	Path    string `json:"path"`
	Deleted bool   `json:"deleted"`
}

// Processes lists all processes.
func Processes(fsys sysx.FS) ([]Process, error) { return nil, nil }

// Sockets lists TCP and UDP sockets (IPv4 and IPv6) with owning PIDs.
func Sockets(fsys sysx.FS) ([]Socket, error) { return nil, nil }

// Mappings lists files mapped by a process (from /proc/PID/maps).
func Mappings(fsys sysx.FS, pid int) ([]Mapping, error) { return nil, nil }

// Snapshot is the process and socket state shared by modules in one scan.
type Snapshot struct {
	Processes []Process
	Sockets   []Socket
	byPID     map[int]*Process
}

// Process returns the process with pid.
func (s *Snapshot) Process(pid int) (*Process, bool) {
	p, ok := s.byPID[pid]
	return p, ok
}

// Listening returns listening TCP sockets and bound UDP sockets.
func (s *Snapshot) Listening() []Socket { return nil }

// Shared returns the snapshot, read once per scan.
func Shared(ctx context.Context, env *scan.Env) (*Snapshot, error) {
	return &Snapshot{byPID: map[int]*Process{}}, nil
}

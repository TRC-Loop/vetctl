// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

// Package procfs reads processes and sockets from /proc without external tools.
package procfs

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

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

// Name returns the executable base name, falling back to comm.
func (p Process) Name() string {
	if p.Exe != "" {
		return path.Base(p.Exe)
	}
	return p.Comm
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
func (s Socket) Public() bool {
	if s.LocalIP == nil {
		return false
	}
	if s.LocalIP.IsUnspecified() {
		return true
	}
	return !s.LocalIP.IsLoopback()
}

// Family returns "tcp" or "udp" without the IP version.
func (s Socket) Family() string { return strings.TrimSuffix(s.Proto, "6") }

// Mapping is one file mapped into a process.
type Mapping struct {
	Path    string `json:"path"`
	Deleted bool   `json:"deleted"`
}

var tcpStates = map[string]string{
	"01": "ESTABLISHED", "02": "SYN_SENT", "03": "SYN_RECV", "04": "FIN_WAIT1",
	"05": "FIN_WAIT2", "06": "TIME_WAIT", "07": "CLOSE", "08": "CLOSE_WAIT",
	"09": "LAST_ACK", "0A": "LISTEN", "0B": "CLOSING", "0C": "NEW_SYN_RECV",
}

// Processes lists all processes.
func Processes(fsys sysx.FS) ([]Process, error) {
	entries, err := fsys.ReadDir("/proc")
	if err != nil {
		return nil, err
	}
	var out []Process
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		p, err := ReadProcess(fsys, pid)
		if err != nil {
			continue // process exited or not readable
		}
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PID < out[j].PID })
	return out, nil
}

// ReadProcess reads one process.
func ReadProcess(fsys sysx.FS, pid int) (Process, error) {
	dir := fmt.Sprintf("/proc/%d", pid)
	p := Process{PID: pid, UID: -1}
	stat, err := fsys.ReadFile(dir + "/stat")
	if err != nil {
		return p, err
	}
	if err := parseStat(string(stat), &p); err != nil {
		return p, err
	}
	if b, err := fsys.ReadFile(dir + "/status"); err == nil {
		p.UID = parseStatusUID(string(b))
	}
	if b, err := fsys.ReadFile(dir + "/cmdline"); err == nil && len(b) > 0 {
		for _, a := range bytes.Split(bytes.TrimRight(b, "\x00"), []byte{0}) {
			p.Cmdline = append(p.Cmdline, string(a))
		}
	}
	if exe, err := fsys.Readlink(dir + "/exe"); err == nil {
		if strings.HasSuffix(exe, " (deleted)") {
			p.ExeDeleted = true
			exe = strings.TrimSuffix(exe, " (deleted)")
		}
		p.Exe = exe
	}
	if b, err := fsys.ReadFile(dir + "/cgroup"); err == nil {
		p.Container = ContainerID(string(b))
	}
	return p, nil
}

// parseStat parses /proc/PID/stat. comm may contain spaces and parens, so
// it is delimited by the first "(" and the last ")".
func parseStat(s string, p *Process) error {
	open := strings.IndexByte(s, '(')
	closeIdx := strings.LastIndexByte(s, ')')
	if open < 0 || closeIdx < open {
		return fmt.Errorf("malformed stat")
	}
	p.Comm = s[open+1 : closeIdx]
	fields := strings.Fields(s[closeIdx+1:])
	// fields[0] is state (field 3); ppid is field 4, utime 14, stime 15.
	if len(fields) < 13 {
		return fmt.Errorf("short stat")
	}
	p.PPID, _ = strconv.Atoi(fields[1])
	ut, _ := strconv.ParseUint(fields[11], 10, 64)
	st, _ := strconv.ParseUint(fields[12], 10, 64)
	p.CPUTicks = ut + st
	return nil
}

func parseStatusUID(s string) int {
	for line := range strings.SplitSeq(s, "\n") {
		if rest, ok := strings.CutPrefix(line, "Uid:"); ok {
			f := strings.Fields(rest)
			if len(f) > 0 {
				if n, err := strconv.Atoi(f[0]); err == nil {
					return n
				}
			}
		}
	}
	return -1
}

var containerRe = regexp.MustCompile(`(?:docker[-/]|containerd[-/:]|cri-containerd[-:]|libpod-|crio-)([0-9a-f]{64})`)

// ContainerID extracts a container ID from /proc/PID/cgroup content.
func ContainerID(cgroup string) string {
	if m := containerRe.FindStringSubmatch(cgroup); m != nil {
		return m[1]
	}
	return ""
}

// Sockets lists TCP and UDP sockets (IPv4 and IPv6) with owning PIDs.
func Sockets(fsys sysx.FS) ([]Socket, error) {
	var out []Socket
	var firstErr error
	for _, proto := range []string{"tcp", "tcp6", "udp", "udp6"} {
		b, err := fsys.ReadFile("/proc/net/" + proto)
		if err != nil {
			if firstErr == nil && !os.IsNotExist(err) {
				firstErr = err
			}
			continue
		}
		out = append(out, ParseNet(proto, string(b))...)
	}
	if len(out) == 0 && firstErr != nil {
		return nil, firstErr
	}
	owners := socketOwners(fsys)
	for i := range out {
		out[i].PIDs = owners[out[i].Inode]
	}
	return out, nil
}

// ParseNet parses the content of /proc/net/{tcp,tcp6,udp,udp6}.
func ParseNet(proto, data string) []Socket {
	var out []Socket
	sc := bufio.NewScanner(strings.NewReader(data))
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		f := strings.Fields(sc.Text())
		if len(f) < 10 {
			continue
		}
		lip, lport, err1 := parseAddr(f[1])
		rip, rport, err2 := parseAddr(f[2])
		if err1 != nil || err2 != nil {
			continue
		}
		s := Socket{Proto: proto, LocalIP: lip, LocalPort: lport, RemoteIP: rip, RemotePort: rport}
		state := strings.ToUpper(f[3])
		if strings.HasPrefix(proto, "udp") {
			// UDP sockets use state 07 (CLOSE) when bound and unconnected.
			if state == "07" {
				s.State = "LISTEN"
			} else {
				s.State = tcpStates[state]
			}
		} else {
			s.State = tcpStates[state]
		}
		s.UID, _ = strconv.Atoi(f[7])
		s.Inode, _ = strconv.ParseUint(f[9], 10, 64)
		if s.RemoteIP != nil && s.RemoteIP.IsUnspecified() {
			s.RemoteIP = nil
		}
		out = append(out, s)
	}
	return out
}

// parseAddr decodes "0100007F:0050" (little endian per 32 bit word).
func parseAddr(s string) (net.IP, int, error) {
	host, port, ok := strings.Cut(s, ":")
	if !ok {
		return nil, 0, fmt.Errorf("bad address %q", s)
	}
	raw, err := hex.DecodeString(host)
	if err != nil || (len(raw) != 4 && len(raw) != 16) {
		return nil, 0, fmt.Errorf("bad address %q", s)
	}
	ip := make(net.IP, len(raw))
	for i := 0; i < len(raw); i += 4 {
		ip[i], ip[i+1], ip[i+2], ip[i+3] = raw[i+3], raw[i+2], raw[i+1], raw[i]
	}
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	p, err := strconv.ParseUint(port, 16, 16)
	if err != nil {
		return nil, 0, err
	}
	return ip, int(p), nil
}

// socketOwners maps socket inodes to PIDs via /proc/*/fd links.
func socketOwners(fsys sysx.FS) map[uint64][]int {
	out := map[uint64][]int{}
	entries, err := fsys.ReadDir("/proc")
	if err != nil {
		return out
	}
	for _, e := range entries {
		pid, err := strconv.Atoi(e.Name())
		if err != nil {
			continue
		}
		fdDir := fmt.Sprintf("/proc/%d/fd", pid)
		fds, err := fsys.ReadDir(fdDir)
		if err != nil {
			continue
		}
		for _, fd := range fds {
			link, err := fsys.Readlink(fdDir + "/" + fd.Name())
			if err != nil {
				continue
			}
			rest, ok := strings.CutPrefix(link, "socket:[")
			if !ok {
				continue
			}
			ino, err := strconv.ParseUint(strings.TrimSuffix(rest, "]"), 10, 64)
			if err != nil {
				continue
			}
			if l := out[ino]; len(l) == 0 || l[len(l)-1] != pid {
				out[ino] = append(l, pid)
			}
		}
	}
	return out
}

// Mappings lists files mapped by a process (from /proc/PID/maps).
func Mappings(fsys sysx.FS, pid int) ([]Mapping, error) {
	b, err := fsys.ReadFile(fmt.Sprintf("/proc/%d/maps", pid))
	if err != nil {
		return nil, err
	}
	return ParseMaps(string(b)), nil
}

// ParseMaps parses /proc/PID/maps content into unique file mappings.
func ParseMaps(data string) []Mapping {
	seen := map[string]bool{}
	var out []Mapping
	for line := range strings.SplitSeq(data, "\n") {
		f := strings.Fields(line)
		if len(f) < 6 {
			continue
		}
		p := strings.Join(f[5:], " ")
		if !strings.HasPrefix(p, "/") {
			continue
		}
		m := Mapping{Path: p}
		if strings.HasSuffix(p, " (deleted)") {
			m.Deleted = true
			m.Path = strings.TrimSuffix(p, " (deleted)")
		}
		key := m.Path + strconv.FormatBool(m.Deleted)
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, m)
	}
	return out
}

// Snapshot is the process and socket state shared by modules in one scan.
type Snapshot struct {
	Processes []Process
	Sockets   []Socket
	byPID     map[int]*Process
}

// NewSnapshot builds a snapshot from processes and sockets.
func NewSnapshot(procs []Process, socks []Socket) *Snapshot {
	s := &Snapshot{Processes: procs, Sockets: socks, byPID: map[int]*Process{}}
	for i := range s.Processes {
		s.byPID[s.Processes[i].PID] = &s.Processes[i]
	}
	return s
}

// Process returns the process with pid.
func (s *Snapshot) Process(pid int) (*Process, bool) {
	p, ok := s.byPID[pid]
	return p, ok
}

// Owner returns the first process owning the socket.
func (s *Snapshot) Owner(sock Socket) (*Process, bool) {
	for _, pid := range sock.PIDs {
		if p, ok := s.byPID[pid]; ok {
			return p, true
		}
	}
	return nil, false
}

// Listening returns listening TCP sockets and bound UDP sockets.
func (s *Snapshot) Listening() []Socket {
	var out []Socket
	for _, sock := range s.Sockets {
		if sock.State == "LISTEN" {
			out = append(out, sock)
		}
	}
	return out
}

// Established returns established TCP connections.
func (s *Snapshot) Established() []Socket {
	var out []Socket
	for _, sock := range s.Sockets {
		if sock.State == "ESTABLISHED" && sock.RemoteIP != nil {
			out = append(out, sock)
		}
	}
	return out
}

// Shared returns the snapshot, read once per scan.
func Shared(ctx context.Context, env *scan.Env) (*Snapshot, error) {
	v, err := env.Memo("procfs.snapshot", func() (any, error) {
		procs, err := Processes(env.FS)
		if err != nil {
			return nil, err
		}
		socks, err := Sockets(env.FS)
		if err != nil {
			return nil, err
		}
		return NewSnapshot(procs, socks), nil
	})
	if err != nil {
		return nil, err
	}
	return v.(*Snapshot), nil
}

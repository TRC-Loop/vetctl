// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package procfs

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/TRC-Loop/vetctl/internal/sysx"
)

const tcpData = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1001 1 0 100 0 0 10 0
   1: 0100007F:0CEA 00000000:0000 0A 00000000:00000000 00:00000000 00000000   112        0 1002 1 0 100 0 0 10 0
   2: 0F02000A:0016 0202000A:D431 01 00000000:00000000 02:000A7B8D 00000000     0        0 1003 4 0 20 4 29 10 -1
`

const tcp6Data = `  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000000000000:01BB 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2001 1 0 100 0 0 10 0
   1: 0000000000000000FFFF00000100007F:1F90 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2002 1 0 100 0 0 10 0
`

func TestParseNet(t *testing.T) {
	s := ParseNet("tcp", tcpData)
	if len(s) != 3 {
		t.Fatalf("got %d sockets", len(s))
	}
	if s[0].LocalPort != 22 || !s[0].Public() || s[0].State != "LISTEN" {
		t.Errorf("sock0 = %+v", s[0])
	}
	if s[1].LocalIP.String() != "127.0.0.1" || s[1].LocalPort != 3306 || s[1].Public() || s[1].UID != 112 {
		t.Errorf("sock1 = %+v", s[1])
	}
	if s[2].State != "ESTABLISHED" || s[2].RemoteIP.String() != "10.0.2.2" || s[2].LocalIP.String() != "10.0.2.15" {
		t.Errorf("sock2 = %+v", s[2])
	}
	s6 := ParseNet("tcp6", tcp6Data)
	if len(s6) != 2 || s6[0].LocalPort != 443 || !s6[0].Public() {
		t.Fatalf("tcp6 = %+v", s6)
	}
	if s6[1].LocalIP.String() != "127.0.0.1" || s6[1].Public() {
		t.Errorf("mapped v4 = %+v", s6[1])
	}
}

func TestParseStatAndContainer(t *testing.T) {
	var p Process
	if err := parseStat("1234 (my (weird) proc) S 1 1234 1234 0 -1 4194560 100 0 0 0 50 25 0 0 20 0 1 0 100 0 0", &p); err != nil {
		t.Fatal(err)
	}
	if p.Comm != "my (weird) proc" || p.PPID != 1 || p.CPUTicks != 75 {
		t.Errorf("got %+v", p)
	}
	id := "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
	for _, cg := range []string{
		"0::/system.slice/docker-" + id + ".scope\n",
		"12:pids:/docker/" + id + "\n",
		"0::/kubepods/besteffort/pod1/cri-containerd-" + id + ".scope\n",
	} {
		if got := ContainerID(cg); got != id {
			t.Errorf("%q: got %q", cg, got)
		}
	}
	if ContainerID("0::/user.slice/user-1000.slice\n") != "" {
		t.Error("host process matched container")
	}
}

func TestParseMaps(t *testing.T) {
	data := "7f00-7f01 r-xp 00000000 08:01 123 /usr/lib/libssl.so.3 (deleted)\n" +
		"7f01-7f02 r--p 00000000 08:01 123 /usr/lib/libssl.so.3 (deleted)\n" +
		"7f02-7f03 r-xp 00000000 08:01 124 /usr/lib/libc.so.6\n" +
		"7ffd-7ffe rw-p 00000000 00:00 0 [stack]\n"
	m := ParseMaps(data)
	if len(m) != 2 || !m[0].Deleted || m[0].Path != "/usr/lib/libssl.so.3" || m[1].Deleted {
		t.Fatalf("got %+v", m)
	}
}

func TestSnapshotFromFixture(t *testing.T) {
	root := t.TempDir()
	w := func(p, data string) {
		full := filepath.Join(root, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	w("/proc/net/tcp", tcpData)
	w("/proc/42/stat", "42 (sshd) S 1 42 42 0 -1 0 0 0 0 0 3 4 0 0 20 0 1 0 1 0 0")
	w("/proc/42/status", "Name:\tsshd\nUid:\t0\t0\t0\t0\n")
	w("/proc/42/cmdline", "/usr/sbin/sshd\x00-D\x00")
	w("/proc/42/cgroup", "0::/system.slice/ssh.service\n")
	if err := os.MkdirAll(filepath.Join(root, "/proc/42/fd"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/usr/sbin/sshd", filepath.Join(root, "/proc/42/exe")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("socket:[1001]", filepath.Join(root, "/proc/42/fd/3")); err != nil {
		t.Fatal(err)
	}
	fsys := sysx.FS{Root: root}
	procs, err := Processes(fsys)
	if err != nil || len(procs) != 1 {
		t.Fatalf("procs %v %v", procs, err)
	}
	p := procs[0]
	if p.Comm != "sshd" || p.Exe != "/usr/sbin/sshd" || p.UID != 0 || len(p.Cmdline) != 2 || p.Name() != "sshd" {
		t.Errorf("proc = %+v", p)
	}
	socks, err := Sockets(fsys)
	if err != nil {
		t.Fatal(err)
	}
	snap := NewSnapshot(procs, socks)
	var found bool
	for _, s := range snap.Listening() {
		if s.LocalPort == 22 {
			owner, ok := snap.Owner(s)
			found = ok && owner.PID == 42
		}
	}
	if !found {
		t.Error("port 22 not mapped to pid 42")
	}
	if len(snap.Established()) != 1 {
		t.Errorf("established = %d", len(snap.Established()))
	}
}

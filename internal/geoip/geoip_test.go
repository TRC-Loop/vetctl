// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package geoip

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/TRC-Loop/vetctl/internal/config"
)

// --- minimal MMDB writer for tests ---

func encString(s string) []byte {
	if len(s) >= 29 {
		panic("test strings must be short")
	}
	return append([]byte{byte(2<<5 | len(s))}, s...)
}

func encUint(typ byte, n int, v uint64) []byte {
	out := []byte{typ<<5 | byte(n)}
	for i := n - 1; i >= 0; i-- {
		out = append(out, byte(v>>(8*uint(i))))
	}
	return out
}

// encMap encodes key/value pairs; values are already encoded.
func encMap(kv ...any) []byte {
	out := []byte{byte(7<<5 | len(kv)/2)}
	for i := 0; i < len(kv); i += 2 {
		out = append(out, encString(kv[i].(string))...)
		out = append(out, kv[i+1].([]byte)...)
	}
	return out
}

func encPointer(p int) []byte { return []byte{byte(1<<5 | (p>>8)&7), byte(p)} }

type tnode struct {
	child [2]*tnode
	data  int // offset into data section, -1 for none
}

type entry struct {
	cidr string
	data int
}

func writeDB(t *testing.T, ipVersion, recordSize int, entries []entry, data []byte) []byte {
	t.Helper()
	root := &tnode{data: -1}
	for _, e := range entries {
		_, n, err := net.ParseCIDR(e.cidr)
		if err != nil {
			t.Fatal(err)
		}
		ones, _ := n.Mask.Size()
		ip := []byte(n.IP.To4())
		prefix := 0
		if ipVersion == 6 {
			ip = []byte(n.IP.To16())
			if v4 := n.IP.To4(); v4 != nil {
				ip = append(make([]byte, 12), v4...)
				prefix = 96
			}
		}
		total := prefix + ones
		if ipVersion == 6 && n.IP.To4() == nil {
			total = ones
		}
		cur := root
		for i := range total {
			bit := (ip[i/8] >> (7 - uint(i%8))) & 1
			if cur.child[bit] == nil {
				cur.child[bit] = &tnode{data: -1}
			}
			cur = cur.child[bit]
		}
		cur.data = e.data
	}
	// Number internal nodes breadth first.
	var order []*tnode
	index := map[*tnode]int{}
	queue := []*tnode{root}
	for len(queue) > 0 {
		n := queue[0]
		queue = queue[1:]
		if n.data >= 0 {
			continue
		}
		index[n] = len(order)
		order = append(order, n)
		for _, c := range n.child {
			if c != nil {
				queue = append(queue, c)
			}
		}
	}
	count := len(order)
	rec := func(c *tnode) uint64 {
		switch {
		case c == nil:
			return uint64(count)
		case c.data >= 0:
			return uint64(count + 16 + c.data)
		}
		return uint64(index[c])
	}
	var tree []byte
	for _, n := range order {
		l, r := rec(n.child[0]), rec(n.child[1])
		switch recordSize {
		case 24:
			tree = append(tree, byte(l>>16), byte(l>>8), byte(l), byte(r>>16), byte(r>>8), byte(r))
		case 28:
			tree = append(tree, byte(l>>16), byte(l>>8), byte(l), byte((l>>24)&0x0f)<<4|byte((r>>24)&0x0f), byte(r>>16), byte(r>>8), byte(r))
		case 32:
			tree = append(tree, byte(l>>24), byte(l>>16), byte(l>>8), byte(l), byte(r>>24), byte(r>>16), byte(r>>8), byte(r))
		}
	}
	var out bytes.Buffer
	out.Write(tree)
	out.Write(make([]byte, 16))
	out.Write(data)
	out.Write(metaMarker)
	out.Write(encMap(
		"node_count", encUint(6, 4, uint64(count)),
		"record_size", encUint(5, 2, uint64(recordSize)),
		"ip_version", encUint(5, 2, uint64(ipVersion)),
		"database_type", encString("Test-Country"),
	))
	return out.Bytes()
}

// maxmindData returns a data section with a shared "DE" string referenced
// by pointer, a MaxMind style record and an IPinfo style record.
func testData() (data []byte, mm, regOnly, ipinfo int) {
	data = append(data, encString("DE")...) // offset 0, target of a pointer
	mm = len(data)
	data = append(data, encMap("country", encMap("iso_code", encPointer(0), "names", encMap("en", encString("Germany"))))...)
	regOnly = len(data)
	data = append(data, encMap("registered_country", encMap("iso_code", encString("FR")))...)
	ipinfo = len(data)
	data = append(data, encMap("country_code", encString("US"), "asn", encString("AS15169"))...)
	return
}

func TestReader(t *testing.T) {
	data, mm, reg, ii := testData()
	entries := []entry{{"1.0.0.0/8", mm}, {"2.2.0.0/16", reg}, {"8.8.8.0/24", ii}}
	for _, tc := range []struct{ ver, size int }{{4, 24}, {6, 28}, {6, 32}, {4, 32}} {
		es := entries
		if tc.ver == 6 {
			es = append(es, entry{"2001:db8::/32", ii})
		}
		db, err := FromBytes(writeDB(t, tc.ver, tc.size, es, data))
		if err != nil {
			t.Fatalf("v%d/%d: %v", tc.ver, tc.size, err)
		}
		for ip, want := range map[string]string{"1.2.3.4": "DE", "2.2.9.9": "FR", "8.8.8.8": "US", "9.9.9.9": ""} {
			got, err := db.Country(net.ParseIP(ip))
			if err != nil || got != want {
				t.Errorf("v%d/%d %s: got %q (%v), want %q", tc.ver, tc.size, ip, got, err, want)
			}
		}
		if tc.ver == 6 {
			if got, _ := db.Country(net.ParseIP("2001:db8::1")); got != "US" {
				t.Errorf("v6 lookup = %q", got)
			}
		}
		if db.Metadata().DatabaseType != "Test-Country" {
			t.Errorf("metadata = %+v", db.Metadata())
		}
	}
	if _, err := FromBytes([]byte("garbage")); err == nil {
		t.Error("garbage parsed")
	}
}

func TestDecoderTypes(t *testing.T) {
	var buf []byte
	buf = append(buf, 8, 9-7, 1, 2, 3, 4, 5, 6, 7, 8)                // uint64 (extended type 9)
	buf = append(buf, 0, 14-7)                                       // bool false
	buf = append(buf, 1, 14-7)                                       // bool true
	buf = append(buf, 2, 11-7, byte(2<<5|1), 'a', byte(2<<5|1), 'b') // array ["a","b"]
	d := decoder{buf: buf}
	v, off, err := d.decode(0, 0)
	if err != nil || v.(uint64) != 0x0102030405060708 {
		t.Fatalf("uint64 = %v %v", v, err)
	}
	v, off, _ = d.decode(off, 0)
	if v != false {
		t.Errorf("bool false = %v", v)
	}
	v, off, _ = d.decode(off, 0)
	if v != true {
		t.Errorf("bool true = %v", v)
	}
	v, _, err = d.decode(off, 0)
	if a, ok := v.([]any); err != nil || !ok || len(a) != 2 || a[1] != "b" {
		t.Errorf("array = %v %v", v, err)
	}
}

func TestEnsure(t *testing.T) {
	data, mm, _, _ := testData()
	db := writeDB(t, 4, 24, []entry{{"1.0.0.0/8", mm}}, data)
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	zw.Write(db)
	zw.Close()
	var tgz bytes.Buffer
	zw = gzip.NewWriter(&tgz)
	tw := tar.NewWriter(zw)
	tw.WriteHeader(&tar.Header{Name: "GeoLite2-Country_20261201/GeoLite2-Country.mmdb", Mode: 0o644, Size: int64(len(db)), Typeflag: tar.TypeReg})
	tw.Write(db)
	tw.Close()
	zw.Close()

	var sawAuth, sawToken bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.Contains(r.URL.Path, "dbip-country-lite-2026-11"):
			w.Write(gz.Bytes())
		case strings.Contains(r.URL.Path, "dbip"):
			http.NotFound(w, r) // current month not published yet
		case strings.Contains(r.URL.Path, "maxmind"):
			u, p, ok := r.BasicAuth()
			sawAuth = ok && u == "123" && p == "key"
			w.Write(tgz.Bytes())
		case strings.Contains(r.URL.Path, "ipinfo"):
			sawToken = r.URL.Query().Get("token") == "tok"
			w.Write(db)
		}
	}))
	defer srv.Close()
	oldD, oldM, oldI, oldNow := dbipURL, maxmindURL, ipinfoURL, now
	dbipURL = srv.URL + "/dbip-country-lite-%s.mmdb.gz"
	maxmindURL = srv.URL + "/maxmind?suffix=tar.gz"
	ipinfoURL = srv.URL + "/ipinfo"
	now = func() time.Time { return time.Date(2026, 12, 5, 0, 0, 0, 0, time.UTC) }
	defer func() { dbipURL, maxmindURL, ipinfoURL, now = oldD, oldM, oldI, oldNow }()

	ctx := context.Background()
	cache := t.TempDir()
	for _, cfg := range []config.GeoIP{
		{Provider: "dbip"},
		{Provider: "maxmind", AccountID: "123", LicenseKey: "key"},
		{Provider: "ipinfo", Token: "tok"},
	} {
		p, err := Ensure(ctx, cfg, cache, srv.Client(), false)
		if err != nil {
			t.Fatalf("%s: %v", cfg.Provider, err)
		}
		d, err := Open(p)
		if err != nil {
			t.Fatal(err)
		}
		if c, _ := d.Country(net.ParseIP("1.1.1.1")); c != "DE" {
			t.Errorf("%s: country %q", cfg.Provider, c)
		}
	}
	if !sawAuth || !sawToken {
		t.Errorf("auth %v token %v", sawAuth, sawToken)
	}
	// Offline: existing file is fine, missing is an error.
	if _, err := Ensure(ctx, config.GeoIP{Provider: "dbip"}, cache, nil, true); err != nil {
		t.Errorf("offline existing: %v", err)
	}
	if _, err := Ensure(ctx, config.GeoIP{Provider: "dbip"}, t.TempDir(), nil, true); err == nil {
		t.Error("offline missing should fail")
	}
	// Explicit database path wins.
	explicit := filepath.Join(t.TempDir(), "x.mmdb")
	os.WriteFile(explicit, db, 0o644)
	if p, err := Ensure(ctx, config.GeoIP{Database: explicit}, cache, nil, false); err != nil || p != explicit {
		t.Errorf("explicit = %q %v", p, err)
	}
	if _, err := Ensure(ctx, config.GeoIP{}, cache, nil, false); err != ErrNotConfigured {
		t.Errorf("unconfigured = %v", err)
	}
}

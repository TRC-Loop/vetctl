// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

// Package geoip reads MaxMind DB (MMDB) country databases and downloads
// them from DB-IP Lite, MaxMind GeoLite2 or IPinfo Lite.
package geoip

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"math/big"
	"net"
	"os"
)

var metaMarker = []byte("\xab\xcd\xefMaxMind.com")

// Metadata is the MMDB metadata section (fields vetctl uses).
type Metadata struct {
	NodeCount    uint64
	RecordSize   uint64
	IPVersion    uint64
	DatabaseType string
	BuildEpoch   uint64
}

// DB is an open MMDB file.
type DB struct {
	buf      []byte // whole file
	tree     []byte
	data     []byte // data section
	meta     Metadata
	ipv4Root uint64 // node after 96 zero bits in an IPv6 tree
}

// Open reads an MMDB file.
func Open(path string) (*DB, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	db, err := FromBytes(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return db, nil
}

// FromBytes parses an MMDB database held in memory.
func FromBytes(b []byte) (*DB, error) {
	i := bytes.LastIndex(b, metaMarker)
	if i < 0 {
		return nil, errors.New("not a MaxMind DB file (metadata marker missing)")
	}
	md := decoder{buf: b[i+len(metaMarker):]}
	v, _, err := md.decode(0, 0)
	if err != nil {
		return nil, fmt.Errorf("metadata: %w", err)
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("metadata is not a map")
	}
	db := &DB{buf: b}
	db.meta.NodeCount = toUint(m["node_count"])
	db.meta.RecordSize = toUint(m["record_size"])
	db.meta.IPVersion = toUint(m["ip_version"])
	db.meta.BuildEpoch = toUint(m["build_epoch"])
	db.meta.DatabaseType, _ = m["database_type"].(string)
	switch db.meta.RecordSize {
	case 24, 28, 32:
	default:
		return nil, fmt.Errorf("unsupported record size %d", db.meta.RecordSize)
	}
	treeSize := db.meta.RecordSize * 2 / 8 * db.meta.NodeCount
	if treeSize+16 > uint64(i) {
		return nil, errors.New("search tree larger than file")
	}
	db.tree = b[:treeSize]
	db.data = b[treeSize+16 : i]
	if db.meta.IPVersion == 6 {
		node := uint64(0)
		for range 96 {
			if node >= db.meta.NodeCount {
				break
			}
			node = db.record(node, 0)
		}
		db.ipv4Root = node
	}
	return db, nil
}

// Metadata returns the database metadata.
func (d *DB) Metadata() Metadata { return d.meta }

func toUint(v any) uint64 {
	switch x := v.(type) {
	case uint64:
		return x
	case uint32:
		return uint64(x)
	case uint16:
		return uint64(x)
	case int32:
		return uint64(x)
	}
	return 0
}

// record reads the left (bit 0) or right (bit 1) record of node.
func (d *DB) record(node uint64, bit int) uint64 {
	switch d.meta.RecordSize {
	case 24:
		o := node * 6
		if bit == 1 {
			o += 3
		}
		b := d.tree[o : o+3]
		return uint64(b[0])<<16 | uint64(b[1])<<8 | uint64(b[2])
	case 28:
		b := d.tree[node*7 : node*7+7]
		if bit == 0 {
			return uint64(b[3]&0xf0)<<20 | uint64(b[0])<<16 | uint64(b[1])<<8 | uint64(b[2])
		}
		return uint64(b[3]&0x0f)<<24 | uint64(b[4])<<16 | uint64(b[5])<<8 | uint64(b[6])
	default: // 32
		o := node * 8
		if bit == 1 {
			o += 4
		}
		return uint64(binary.BigEndian.Uint32(d.tree[o : o+4]))
	}
}

// Lookup returns the record for ip, or nil when the address is not in the database.
func (d *DB) Lookup(ip net.IP) (any, error) {
	if d == nil {
		return nil, errors.New("geoip: database not open")
	}
	var bits []byte
	node := uint64(0)
	if v4 := ip.To4(); v4 != nil {
		bits = v4
		if d.meta.IPVersion == 6 {
			node = d.ipv4Root
		}
	} else {
		if d.meta.IPVersion == 4 {
			return nil, nil
		}
		bits = ip.To16()
		if bits == nil {
			return nil, fmt.Errorf("invalid IP %v", ip)
		}
	}
	n := d.meta.NodeCount
	for i := 0; i < len(bits)*8 && node < n; i++ {
		bit := int(bits[i/8]>>(7-uint(i%8))) & 1
		node = d.record(node, bit)
	}
	switch {
	case node == n:
		return nil, nil
	case node < n:
		return nil, errors.New("geoip: invalid search tree")
	}
	off := node - n - 16
	if off >= uint64(len(d.data)) {
		return nil, errors.New("geoip: invalid data pointer")
	}
	dec := decoder{buf: d.data}
	v, _, err := dec.decode(off, 0)
	return v, err
}

// Country returns the ISO 3166-1 alpha-2 country code for ip ("" if unknown).
// It understands the MaxMind/DB-IP layout (country.iso_code, then
// registered_country.iso_code) and IPinfo Lite (country_code).
func (d *DB) Country(ip net.IP) (string, error) {
	v, err := d.Lookup(ip)
	if err != nil || v == nil {
		return "", err
	}
	m, ok := v.(map[string]any)
	if !ok {
		return "", nil
	}
	for _, k := range []string{"country", "registered_country"} {
		if sub, ok := m[k].(map[string]any); ok {
			if s, ok := sub["iso_code"].(string); ok && s != "" {
				return s, nil
			}
		}
	}
	if s, ok := m["country_code"].(string); ok {
		return s, nil
	}
	return "", nil
}

// decoder decodes the MMDB data section format.
type decoder struct{ buf []byte }

const maxDepth = 32

func (d decoder) need(off, n uint64) error {
	if off+n > uint64(len(d.buf)) {
		return errors.New("geoip: unexpected end of data")
	}
	return nil
}

// ctrl decodes a control byte at off and returns type, size and the offset
// after the control bytes.
func (d decoder) ctrl(off uint64) (typ int, size uint64, next uint64, err error) {
	if err = d.need(off, 1); err != nil {
		return
	}
	c := d.buf[off]
	off++
	typ = int(c >> 5)
	if typ == 0 {
		if err = d.need(off, 1); err != nil {
			return
		}
		typ = 7 + int(d.buf[off])
		off++
	}
	if typ == 1 { // pointer: size bits are part of the pointer
		return typ, uint64(c & 0x1f), off, nil
	}
	size = uint64(c & 0x1f)
	switch size {
	case 29:
		if err = d.need(off, 1); err != nil {
			return
		}
		size = 29 + uint64(d.buf[off])
		off++
	case 30:
		if err = d.need(off, 2); err != nil {
			return
		}
		size = 285 + (uint64(d.buf[off])<<8 | uint64(d.buf[off+1]))
		off += 2
	case 31:
		if err = d.need(off, 3); err != nil {
			return
		}
		size = 65821 + (uint64(d.buf[off])<<16 | uint64(d.buf[off+1])<<8 | uint64(d.buf[off+2]))
		off += 3
	}
	return typ, size, off, nil
}

func (d decoder) uintN(off, n uint64) (uint64, error) {
	if err := d.need(off, n); err != nil {
		return 0, err
	}
	var v uint64
	for _, b := range d.buf[off : off+n] {
		v = v<<8 | uint64(b)
	}
	return v, nil
}

// decode decodes the value at off and returns it with the offset after it.
func (d decoder) decode(off uint64, depth int) (any, uint64, error) {
	if depth > maxDepth {
		return nil, 0, errors.New("geoip: data nested too deeply")
	}
	typ, size, off, err := d.ctrl(off)
	if err != nil {
		return nil, 0, err
	}
	switch typ {
	case 1: // pointer
		ss := (size >> 3) & 0x3
		vvv := size & 0x7
		var p uint64
		switch ss {
		case 0:
			b, err := d.uintN(off, 1)
			if err != nil {
				return nil, 0, err
			}
			p, off = vvv<<8|b, off+1
		case 1:
			b, err := d.uintN(off, 2)
			if err != nil {
				return nil, 0, err
			}
			p, off = (vvv<<16|b)+2048, off+2
		case 2:
			b, err := d.uintN(off, 3)
			if err != nil {
				return nil, 0, err
			}
			p, off = (vvv<<24|b)+526336, off+3
		default:
			b, err := d.uintN(off, 4)
			if err != nil {
				return nil, 0, err
			}
			p, off = b, off+4
		}
		v, _, err := d.decode(p, depth+1)
		return v, off, err
	case 2: // UTF-8 string
		if err := d.need(off, size); err != nil {
			return nil, 0, err
		}
		return string(d.buf[off : off+size]), off + size, nil
	case 3: // double
		if size != 8 {
			return nil, 0, errors.New("geoip: bad double size")
		}
		v, err := d.uintN(off, 8)
		return math.Float64frombits(v), off + 8, err
	case 4: // bytes
		if err := d.need(off, size); err != nil {
			return nil, 0, err
		}
		return append([]byte(nil), d.buf[off:off+size]...), off + size, nil
	case 5, 6, 9: // uint16, uint32, uint64
		v, err := d.uintN(off, size)
		return v, off + size, err
	case 10: // uint128
		if err := d.need(off, size); err != nil {
			return nil, 0, err
		}
		v := new(big.Int).SetBytes(d.buf[off : off+size])
		if v.IsUint64() {
			return v.Uint64(), off + size, nil
		}
		return v, off + size, nil
	case 7: // map
		m := make(map[string]any, size)
		for range size {
			k, n, err := d.decode(off, depth+1)
			if err != nil {
				return nil, 0, err
			}
			key, ok := k.(string)
			if !ok {
				return nil, 0, errors.New("geoip: map key is not a string")
			}
			v, n2, err := d.decode(n, depth+1)
			if err != nil {
				return nil, 0, err
			}
			m[key], off = v, n2
		}
		return m, off, nil
	case 8: // int32
		v, err := d.uintN(off, size)
		return int32(uint32(v)), off + size, err
	case 11: // array
		a := make([]any, 0, size)
		for range size {
			v, n, err := d.decode(off, depth+1)
			if err != nil {
				return nil, 0, err
			}
			a, off = append(a, v), n
		}
		return a, off, nil
	case 12, 13: // data cache container, end marker
		return nil, off, nil
	case 14: // boolean, value in size
		return size != 0, off, nil
	case 15: // float
		if size != 4 {
			return nil, 0, errors.New("geoip: bad float size")
		}
		v, err := d.uintN(off, 4)
		return math.Float32frombits(uint32(v)), off + 4, err
	}
	return nil, 0, fmt.Errorf("geoip: unknown data type %d", typ)
}

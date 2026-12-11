// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package feeds

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strings"
)

// ipRange is an inclusive range of 16 byte (IPv4 mapped) addresses.
type ipRange struct {
	start, end [16]byte
	source     string
}

// IPSet is a set of networks from blocklists, merged into sorted,
// non-overlapping ranges for binary search.
type IPSet struct {
	ranges []ipRange
	count  int
}

func to16(ip net.IP) ([16]byte, bool) {
	var out [16]byte
	ip16 := ip.To16()
	if ip16 == nil {
		return out, false
	}
	copy(out[:], ip16)
	return out, true
}

func less(a, b [16]byte) bool { return bytes.Compare(a[:], b[:]) < 0 }

// next returns a+1, and false on overflow.
func next(a [16]byte) ([16]byte, bool) {
	for i := 15; i >= 0; i-- {
		a[i]++
		if a[i] != 0 {
			return a, true
		}
	}
	return a, false
}

// Contains reports whether ip is listed, and by which list.
func (s *IPSet) Contains(ip net.IP) (string, bool) {
	if s == nil || len(s.ranges) == 0 {
		return "", false
	}
	k, ok := to16(ip)
	if !ok {
		return "", false
	}
	// First range whose start is greater than k; the candidate is the one before.
	i := sort.Search(len(s.ranges), func(i int) bool { return less(k, s.ranges[i].start) })
	if i == 0 {
		return "", false
	}
	r := s.ranges[i-1]
	if !less(r.end, k) {
		return r.source, true
	}
	return "", false
}

// Len returns the number of networks loaded (before merging).
func (s *IPSet) Len() int {
	if s == nil {
		return 0
	}
	return s.count
}

// IPSetBuilder collects networks.
type IPSetBuilder struct {
	ranges []ipRange
	count  int
}

// Add adds a CIDR or a single IP. It returns false for unparsable input.
func (b *IPSetBuilder) Add(entry, source string) bool {
	entry = strings.TrimSpace(entry)
	if entry == "" {
		return false
	}
	var start, end [16]byte
	if strings.Contains(entry, "/") {
		_, n, err := net.ParseCIDR(entry)
		if err != nil {
			return false
		}
		ip := n.IP
		mask := n.Mask
		if v4 := ip.To4(); v4 != nil && len(mask) == 4 {
			ip = v4.To16()
			full := make(net.IPMask, 16)
			for i := range 12 {
				full[i] = 0xff
			}
			copy(full[12:], mask)
			mask = full
		}
		s, ok := to16(ip)
		if !ok || len(mask) != 16 {
			return false
		}
		start = s
		for i := range 16 {
			end[i] = start[i] | ^mask[i]
		}
	} else {
		ip := net.ParseIP(entry)
		if ip == nil {
			return false
		}
		start, _ = to16(ip)
		end = start
	}
	b.ranges = append(b.ranges, ipRange{start: start, end: end, source: source})
	b.count++
	return true
}

// Build merges overlapping ranges. The source of the earliest starting
// range wins for a merged range.
func (b *IPSetBuilder) Build() *IPSet {
	rs := b.ranges
	sort.Slice(rs, func(i, j int) bool { return less(rs[i].start, rs[j].start) })
	var out []ipRange
	for _, r := range rs {
		if n := len(out); n > 0 {
			last := &out[n-1]
			after, ok := next(last.end)
			if !ok || !less(after, r.start) { // overlapping or adjacent
				if less(last.end, r.end) {
					last.end = r.end
				}
				continue
			}
		}
		out = append(out, r)
	}
	return &IPSet{ranges: out, count: b.count}
}

// ParseBlocklist adds every entry of a blocklist file: plain CIDR or IP
// lists with "#" or ";" comments, and Spamhaus NDJSON ({"cidr": ...}).
func ParseBlocklist(b *IPSetBuilder, data []byte, source string) int {
	n := 0
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if line[0] == '{' {
			var obj struct {
				CIDR string `json:"cidr"`
			}
			if json.Unmarshal([]byte(line), &obj) == nil && obj.CIDR != "" && b.Add(obj.CIDR, source) {
				n++
			}
			continue
		}
		field := line
		if i := strings.IndexAny(field, " \t;#,"); i >= 0 {
			field = field[:i]
		}
		if b.Add(field, source) {
			n++
		}
	}
	return n
}

// sourceName gives a blocklist URL a readable name.
func sourceName(raw string) string {
	l := strings.ToLower(raw)
	switch {
	case strings.Contains(l, "spamhaus") && strings.Contains(l, "drop"):
		return "Spamhaus DROP"
	case strings.Contains(l, "feodotracker"):
		return "abuse.ch Feodo Tracker"
	case strings.Contains(l, "sslbl.abuse.ch"):
		return "abuse.ch SSLBL"
	case strings.Contains(l, "firehol_level1"):
		return "FireHOL level1"
	case strings.Contains(l, "firehol"):
		return "FireHOL"
	}
	if u, err := url.Parse(raw); err == nil && u.Host != "" {
		return u.Host
	}
	return raw
}

// Blocklist returns the merged IP blocklists from feeds.blocklists. Lists
// that cannot be loaded are skipped with a warning; it fails only when no
// list could be loaded.
func (c *Client) Blocklist(ctx context.Context) (*IPSet, error) {
	if v, ok := c.cached("blocklist"); ok {
		return v.(*IPSet), nil
	}
	var b IPSetBuilder
	var errs []error
	loaded := 0
	for _, u := range c.cfg.Feeds.Blocklists {
		name := hashKey("blocklist", []byte(u))
		data, err := c.get(ctx, name, u, c.ttl())
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", sourceName(u), err))
			continue
		}
		if ParseBlocklist(&b, data, sourceName(u)) > 0 {
			loaded++
		}
	}
	if loaded == 0 && len(errs) > 0 {
		return nil, fmt.Errorf("blocklists: %w", errors.Join(errs...))
	}
	for _, e := range errs {
		c.warn("blocklist " + e.Error())
	}
	set := b.Build()
	c.store("blocklist", set)
	return set, nil
}

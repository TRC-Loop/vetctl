// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package feeds

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/TRC-Loop/vetctl/internal/report"
)

// ErrNotCached is returned when a feed is needed but neither the cache nor
// the network (offline, or schedule mode) can provide it.
var ErrNotCached = errors.New("feed not cached")

// maxFeedSize caps a single download.
const maxFeedSize = 256 << 20

// meta is stored next to every cached file as NAME.meta.json.
type meta struct {
	Name         string    `json:"name"`
	URL          string    `json:"url"`
	Fetched      time.Time `json:"fetched"`
	ETag         string    `json:"etag,omitempty"`
	LastModified string    `json:"last_modified,omitempty"`
	Size         int64     `json:"size"`
}

func (c *Client) dir() string { return filepath.Join(c.cfg.General.CacheDir, "feeds") }

func (c *Client) ttl() time.Duration {
	if d := c.cfg.Feeds.TTL.Duration; d > 0 {
		return d
	}
	return 12 * time.Hour
}

// safeName turns a feed name into a file name.
func safeName(name string) string {
	var b strings.Builder
	for _, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
			b.WriteRune(r)
		default:
			b.WriteByte('_')
		}
	}
	return b.String()
}

func (c *Client) paths(name string) (data, metaPath string) {
	base := filepath.Join(c.dir(), safeName(name))
	return base, base + ".meta.json"
}

func (c *Client) readCache(name string) ([]byte, *meta) {
	dp, mp := c.paths(name)
	data, err := os.ReadFile(dp)
	if err != nil {
		return nil, nil
	}
	var m meta
	if b, err := os.ReadFile(mp); err == nil {
		_ = json.Unmarshal(b, &m)
	}
	if m.Fetched.IsZero() {
		if st, err := os.Stat(dp); err == nil {
			m.Fetched = st.ModTime()
		}
	}
	return data, &m
}

func (c *Client) writeCache(name string, data []byte, m meta) error {
	if err := os.MkdirAll(c.dir(), 0o750); err != nil {
		return err
	}
	dp, mp := c.paths(name)
	if err := report.AtomicWrite(dp, data, 0o640); err != nil {
		return err
	}
	m.Name, m.Size = name, int64(len(data))
	return report.WriteFile(mp, m, 0o640)
}

// touch records that a cached feed was revalidated (HTTP 304).
func (c *Client) touch(name string, m *meta, now time.Time) {
	m.Fetched = now
	_, mp := c.paths(name)
	_ = report.WriteFile(mp, m, 0o640)
}

// mayFetch decides whether the network may be used for a TTL governed feed.
func (c *Client) mayFetch(name string, cached *meta, ttl time.Duration, now time.Time) bool {
	if c.offline {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.force {
		return true
	}
	switch c.cfg.Feeds.Mode {
	case "schedule":
		return false
	case "always":
		return !c.fetched[name]
	}
	return cached == nil || now.Sub(cached.Fetched) >= ttl
}

func (c *Client) markFetched(name string) {
	c.mu.Lock()
	c.fetched[name] = true
	c.mu.Unlock()
}

// get returns a feed body, from cache when fresh, else via conditional GET.
// When fetching fails and a stale copy exists, the stale copy is returned
// and a warning recorded.
func (c *Client) get(ctx context.Context, name, url string, ttl time.Duration) ([]byte, error) {
	now := time.Now()
	data, m := c.readCache(name)
	if !c.mayFetch(name, m, ttl, now) {
		if data == nil {
			hint := "run: vetctl feeds update"
			if c.offline {
				hint = "offline mode; " + hint + " while online"
			}
			return nil, fmt.Errorf("%s: %w (%s)", name, ErrNotCached, hint)
		}
		return data, nil
	}
	c.status("checking %s", name)
	start := time.Now()
	body, hdr, status, err := c.request(ctx, http.MethodGet, url, nil, m, name)
	if err == nil && status == http.StatusNotModified && data != nil {
		c.touch(name, m, now)
		c.markFetched(name)
		c.info("%s: unchanged since the last download", name)
		return data, nil
	}
	if err == nil && status != http.StatusOK {
		err = fmt.Errorf("HTTP %d", status)
	}
	if err != nil {
		if data != nil && !errors.Is(err, context.Canceled) {
			c.warn(fmt.Sprintf("%s: fetch failed (%v), using cache from %s ago", name, err, age(now.Sub(m.Fetched))))
			return data, nil
		}
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	c.markFetched(name)
	c.info("%s: downloaded %s in %s", name, Size(int64(len(body))), time.Since(start).Round(100*time.Millisecond))
	nm := meta{URL: url, Fetched: now, ETag: hdr.Get("ETag"), LastModified: hdr.Get("Last-Modified")}
	if werr := c.writeCache(name, body, nm); werr != nil {
		c.warn(fmt.Sprintf("%s: could not write cache: %v", name, werr))
	}
	return body, nil
}

// request performs one HTTP request with conditional headers from m. With a
// label, download progress is reported as a status.
func (c *Client) request(ctx context.Context, method, url string, body []byte, m *meta, label string) ([]byte, http.Header, int, error) {
	b, hdr, code, err := c.do(ctx, method, url, body, m, label)
	return b, hdr, code, cleanErr(err)
}

func (c *Client) do(ctx context.Context, method, url string, body []byte, m *meta, label string) ([]byte, http.Header, int, error) {
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, rd)
	if err != nil {
		return nil, nil, 0, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json, text/plain, */*")
	if m != nil {
		if m.ETag != "" {
			req.Header.Set("If-None-Match", m.ETag)
		}
		if m.LastModified != "" {
			req.Header.Set("If-Modified-Since", m.LastModified)
		}
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, nil, 0, err
	}
	defer resp.Body.Close()
	var rd2 io.Reader = resp.Body
	if label != "" {
		rd2 = &progressReader{r: resp.Body, c: c, label: label, total: resp.ContentLength}
	}
	b, err := io.ReadAll(io.LimitReader(rd2, maxFeedSize))
	if err != nil {
		return nil, nil, 0, err
	}
	return b, resp.Header, resp.StatusCode, nil
}

// hashKey derives a short cache key from arbitrary data.
func hashKey(prefix string, data []byte) string {
	sum := sha256.Sum256(data)
	return prefix + "-" + hex.EncodeToString(sum[:])[:16]
}

func age(d time.Duration) string {
	switch {
	case d < time.Minute:
		return "less than a minute"
	case d < time.Hour:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh", int(d.Hours()))
	}
	return fmt.Sprintf("%dd", int(d.Hours()/24))
}

// Age describes how old a cached feed is, e.g. "cached, 2h old", or
// "not cached". Useful for log lines.
func (c *Client) Age(name string) string {
	_, m := c.readCache(name)
	if m == nil {
		return "not cached"
	}
	return "cached, " + age(time.Since(m.Fetched)) + " old"
}

// Status lists the cached feeds.
func (c *Client) Status() []Status {
	entries, err := os.ReadDir(c.dir())
	if err != nil {
		return nil
	}
	now := time.Now()
	var out []Status
	for _, e := range entries {
		n := e.Name()
		if !strings.HasSuffix(n, ".meta.json") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(c.dir(), n))
		if err != nil {
			continue
		}
		var m meta
		if json.Unmarshal(b, &m) != nil {
			continue
		}
		if m.Name == "" {
			m.Name = strings.TrimSuffix(n, ".meta.json")
		}
		ttl := c.ttl()
		if strings.HasPrefix(m.Name, "osv-vuln-") {
			continue // per vulnerability records, not feeds
		}
		out = append(out, Status{Name: m.Name, URL: m.URL, Fetched: m.Fetched, Size: m.Size, Fresh: now.Sub(m.Fetched) < ttl})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

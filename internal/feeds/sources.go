// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package feeds

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ArchIssue is one advisory group (AVG) from security.archlinux.org.
type ArchIssue struct {
	Name     string   `json:"name"` // AVG-1234
	Packages []string `json:"packages"`
	Status   string   `json:"status"`
	Severity string   `json:"severity"`
	Type     string   `json:"type"`
	Affected string   `json:"affected"`
	Fixed    string   `json:"fixed"`
	Issues   []string `json:"issues"` // CVE IDs
}

// Arch returns all Arch Linux advisory groups.
func (c *Client) Arch(ctx context.Context) ([]ArchIssue, error) {
	if v, ok := c.cached("arch"); ok {
		return v.([]ArchIssue), nil
	}
	data, err := c.get(ctx, "arch", c.cfg.Feeds.ArchURL, c.ttl())
	if err != nil {
		return nil, err
	}
	out, err := ParseArch(data)
	if err != nil {
		return nil, err
	}
	c.store("arch", out)
	return out, nil
}

// ParseArch parses security.archlinux.org/issues/all.json.
func ParseArch(data []byte) ([]ArchIssue, error) {
	var raw []struct {
		Name     string   `json:"name"`
		Packages []string `json:"packages"`
		Status   string   `json:"status"`
		Severity string   `json:"severity"`
		Type     string   `json:"type"`
		Affected string   `json:"affected"`
		Fixed    *string  `json:"fixed"`
		Issues   []string `json:"issues"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("arch tracker: %w", err)
	}
	out := make([]ArchIssue, 0, len(raw))
	for _, r := range raw {
		i := ArchIssue{Name: r.Name, Packages: r.Packages, Status: r.Status, Severity: r.Severity, Type: r.Type, Affected: r.Affected, Issues: r.Issues}
		if r.Fixed != nil {
			i.Fixed = *r.Fixed
		}
		out = append(out, i)
	}
	return out, nil
}

// KEVEntry is one CISA Known Exploited Vulnerability.
type KEVEntry struct {
	CVE             string    `json:"cveID"`
	Vendor          string    `json:"vendorProject"`
	Product         string    `json:"product"`
	Name            string    `json:"vulnerabilityName"`
	DateAdded       string    `json:"dateAdded"`
	DueDate         string    `json:"dueDate"`
	KnownRansomware string    `json:"knownRansomwareCampaignUse"`
	Added           time.Time `json:"-"`
}

// KEV returns the CISA KEV catalog keyed by CVE ID.
func (c *Client) KEV(ctx context.Context) (map[string]KEVEntry, error) {
	if v, ok := c.cached("kev"); ok {
		return v.(map[string]KEVEntry), nil
	}
	data, err := c.get(ctx, "kev", c.cfg.Feeds.KEVURL, c.ttl())
	if err != nil {
		return nil, err
	}
	out, err := ParseKEV(data)
	if err != nil {
		return nil, err
	}
	c.store("kev", out)
	return out, nil
}

// ParseKEV parses the CISA KEV JSON feed.
func ParseKEV(data []byte) (map[string]KEVEntry, error) {
	var doc struct {
		Vulnerabilities []KEVEntry `json:"vulnerabilities"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("kev: %w", err)
	}
	out := make(map[string]KEVEntry, len(doc.Vulnerabilities))
	for _, v := range doc.Vulnerabilities {
		if t, err := time.Parse("2006-01-02", v.DateAdded); err == nil {
			v.Added = t
		}
		out[v.CVE] = v
	}
	return out, nil
}

// epssBatch is the number of CVEs per EPSS API request.
const epssBatch = 100

// epssWorkers is how many EPSS batches are fetched at once.
const epssWorkers = 4

type epssEntry struct {
	Score   float64   `json:"score"`
	Fetched time.Time `json:"fetched"`
}

// EPSS returns exploit probabilities (0..1) for the given CVE IDs. Scores
// are cached per CVE for feeds.ttl. CVEs EPSS does not know get 0.
func (c *Client) EPSS(ctx context.Context, cves []string) (map[string]float64, error) {
	out := map[string]float64{}
	if len(cves) == 0 {
		return out, nil
	}
	cache := map[string]epssEntry{}
	data, _ := c.readCache("epss")
	if data != nil {
		_ = json.Unmarshal(data, &cache)
	}
	now := time.Now()
	ttl := c.ttl()
	var missing []string
	seen := map[string]bool{}
	for _, cve := range cves {
		if seen[cve] {
			continue
		}
		seen[cve] = true
		e, ok := cache[cve]
		if ok {
			out[cve] = e.Score
		}
		stale := !ok || now.Sub(e.Fetched) >= ttl || c.cfg.Feeds.Mode == "always" || c.forced()
		if stale && !c.offline && (c.cfg.Feeds.Mode != "schedule" || !ok || c.forced()) {
			missing = append(missing, cve)
		}
	}
	slices.Sort(missing)
	changed := false
	var fetchErr error
	var batches [][]string
	for start := 0; start < len(missing); start += epssBatch {
		batches = append(batches, missing[start:min(start+epssBatch, len(missing))])
	}
	if len(batches) > 0 {
		epssStart := time.Now()
		k := c.newCounter("EPSS: loading exploit scores", len(batches))
		defer func() {
			if fetchErr == nil && ctx.Err() == nil {
				c.info("EPSS: scores for %d CVEs loaded (%s)", len(missing), time.Since(epssStart).Round(100*time.Millisecond))
			}
		}()
		var mu sync.Mutex
		jobs := make(chan []string)
		var wg sync.WaitGroup
		for range min(epssWorkers, len(batches)) {
			wg.Go(func() {
				for batch := range jobs {
					u := c.cfg.Feeds.EPSSURL + "?cve=" + url.QueryEscape(strings.Join(batch, ","))
					body, _, status, err := c.request(ctx, http.MethodGet, u, nil, nil, "")
					if err == nil && status != http.StatusOK {
						err = fmt.Errorf("HTTP %d", status)
					}
					var scores map[string]float64
					if err == nil {
						scores, err = ParseEPSS(body)
					}
					mu.Lock()
					if err != nil {
						fetchErr = err
					} else {
						for _, cve := range batch {
							s := scores[cve]
							out[cve] = s
							cache[cve] = epssEntry{Score: s, Fetched: now}
							changed = true
						}
					}
					mu.Unlock()
					k.add()
				}
			})
		}
	feed:
		for _, b := range batches {
			mu.Lock()
			stop := fetchErr != nil
			mu.Unlock()
			if stop {
				break
			}
			select {
			case jobs <- b:
			case <-ctx.Done():
				break feed
			}
		}
		close(jobs)
		wg.Wait()
		c.status("")
	}
	if err := ctx.Err(); err != nil {
		return out, err
	}
	if changed {
		if enc, err := json.Marshal(cache); err == nil {
			_ = c.writeCache("epss", enc, meta{URL: c.cfg.Feeds.EPSSURL, Fetched: now})
		}
	}
	if fetchErr != nil {
		if len(out) == 0 {
			return out, fmt.Errorf("epss: %w", fetchErr)
		}
		c.warn(fmt.Sprintf("epss: fetch failed (%v), using cached scores", fetchErr))
	}
	return out, nil
}

// ParseEPSS parses an api.first.org EPSS response.
func ParseEPSS(data []byte) (map[string]float64, error) {
	var doc struct {
		Data []struct {
			CVE  string          `json:"cve"`
			EPSS json.RawMessage `json:"epss"`
		} `json:"data"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("epss: %w", err)
	}
	out := map[string]float64{}
	for _, d := range doc.Data {
		s := strings.Trim(string(d.EPSS), `"`)
		if f, err := strconv.ParseFloat(s, 64); err == nil {
			out[d.CVE] = f
		}
	}
	return out, nil
}

// Cycle is one release cycle from endoflife.date.
type Cycle struct {
	Cycle   string     `json:"cycle"`
	EOL     *time.Time `json:"eol,omitempty"` // nil when not announced
	IsEOL   bool       `json:"is_eol"`        // true when endoflife.date says "true" without a date
	Latest  string     `json:"latest,omitempty"`
	LTS     bool       `json:"lts,omitempty"`
	Support *time.Time `json:"support,omitempty"`
}

// EOL returns the release cycles of a product, e.g. "debian", "nginx".
func (c *Client) EOL(ctx context.Context, product string) ([]Cycle, error) {
	key := "eol-" + product
	if v, ok := c.cached(key); ok {
		return v.([]Cycle), nil
	}
	u := strings.TrimRight(c.cfg.Feeds.EOLURL, "/") + "/" + url.PathEscape(product) + ".json"
	data, err := c.get(ctx, key, u, c.ttl())
	if err != nil {
		return nil, err
	}
	out, err := ParseEOL(data)
	if err != nil {
		return nil, fmt.Errorf("endoflife.date %s: %w", product, err)
	}
	c.store(key, out)
	return out, nil
}

// ParseEOL parses an endoflife.date product JSON (API v0, array of cycles).
// Fields that are either a date or a boolean are handled.
func ParseEOL(data []byte) ([]Cycle, error) {
	var raw []map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, err
	}
	out := make([]Cycle, 0, len(raw))
	for _, r := range raw {
		var cy Cycle
		cy.Cycle = scalar(r["cycle"])
		cy.Latest = scalar(r["latest"])
		if t, b := dateOrBool(r["eol"]); t != nil {
			cy.EOL = t
			cy.IsEOL = !t.After(time.Now())
		} else {
			cy.IsEOL = b
		}
		if t, b := dateOrBool(r["lts"]); t != nil {
			cy.LTS = !t.After(time.Now())
		} else {
			cy.LTS = b
		}
		if t, _ := dateOrBool(r["support"]); t != nil {
			cy.Support = t
		}
		out = append(out, cy)
	}
	return out, nil
}

// scalar renders a JSON string or number as a string.
func scalar(raw json.RawMessage) string {
	if len(raw) == 0 || string(raw) == "null" {
		return ""
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	return strings.TrimSpace(string(raw))
}

// dateOrBool decodes a field that is "YYYY-MM-DD", true or false.
func dateOrBool(raw json.RawMessage) (*time.Time, bool) {
	if len(raw) == 0 {
		return nil, false
	}
	var b bool
	if json.Unmarshal(raw, &b) == nil {
		return nil, b
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		if t, err := time.Parse("2006-01-02", s); err == nil {
			return &t, false
		}
	}
	return nil, false
}

// cached and store keep parsed feeds in memory for the life of the client.
func (c *Client) cached(key string) (any, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.force {
		return nil, false
	}
	v, ok := c.memo[key]
	return v, ok
}

func (c *Client) store(key string, v any) {
	c.mu.Lock()
	c.memo[key] = v
	c.mu.Unlock()
}

// UpdateAll refreshes every feed regardless of TTL (vetctl feeds update):
// KEV, the blocklists, the Arch tracker on Arch systems, and every
// endoflife.date product and EPSS score already in the cache.
func (c *Client) UpdateAll(ctx context.Context) error {
	if c.offline {
		return fmt.Errorf("feeds update: %w (offline mode)", ErrNotCached)
	}
	c.mu.Lock()
	c.force = true
	c.memo = map[string]any{}
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		c.force = false
		c.mu.Unlock()
	}()
	var errs []string
	if _, err := c.KEV(ctx); err != nil {
		errs = append(errs, err.Error())
	}
	if _, err := c.Blocklist(ctx); err != nil {
		errs = append(errs, err.Error())
	}
	if isArch() {
		if _, err := c.Arch(ctx); err != nil {
			errs = append(errs, err.Error())
		}
	}
	for _, s := range c.Status() {
		if p, ok := strings.CutPrefix(s.Name, "eol-"); ok {
			if _, err := c.EOL(ctx, p); err != nil {
				errs = append(errs, err.Error())
			}
		}
	}
	if data, _ := c.readCache("epss"); data != nil {
		cache := map[string]epssEntry{}
		if json.Unmarshal(data, &cache) == nil && len(cache) > 0 {
			cves := make([]string, 0, len(cache))
			for k := range cache {
				cves = append(cves, k)
			}
			if _, err := c.EPSS(ctx, cves); err != nil {
				errs = append(errs, err.Error())
			}
		}
	}
	if w := c.Warnings(); len(w) > 0 {
		errs = append(errs, w...)
	}
	if len(errs) > 0 {
		return fmt.Errorf("feeds update: %s", strings.Join(errs, "; "))
	}
	return nil
}

func isArch() bool {
	b, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return false
	}
	s := string(b)
	return strings.Contains(s, "ID=arch") || strings.Contains(s, "ID_LIKE=arch") || strings.Contains(s, "ID=archarm")
}

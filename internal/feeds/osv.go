// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package feeds

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/TRC-Loop/vetctl/internal/finding"
)

// osvBatchSize is the number of queries per querybatch request. OSV allows
// 1000; smaller chunks run in parallel and let the progress bar move.
const osvBatchSize = 100

// osvDetailTTL is how long a vulnerability record is cached.
const osvDetailTTL = 7 * 24 * time.Hour

type osvQuery struct {
	Package   osvPkg `json:"package"`
	Version   string `json:"version,omitempty"`
	PageToken string `json:"page_token,omitempty"`
}

type osvPkg struct {
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem"`
}

type osvBatchResp struct {
	Results []struct {
		Vulns []struct {
			ID       string `json:"id"`
			Modified string `json:"modified"`
		} `json:"vulns"`
		NextPageToken string `json:"next_page_token"`
	} `json:"results"`
}

// osvRecord is the subset of the OSV schema vetctl reads.
type osvRecord struct {
	ID        string   `json:"id"`
	Aliases   []string `json:"aliases"`
	Upstream  []string `json:"upstream"`
	Summary   string   `json:"summary"`
	Details   string   `json:"details"`
	Published string   `json:"published"`
	Severity  []struct {
		Type  string `json:"type"`
		Score string `json:"score"`
	} `json:"severity"`
	Affected []struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		Severity []struct {
			Type  string `json:"type"`
			Score string `json:"score"`
		} `json:"severity"`
		Ranges []struct {
			Type   string           `json:"type"`
			Events []map[string]any `json:"events"`
		} `json:"ranges"`
		EcosystemSpecific map[string]any `json:"ecosystem_specific"`
		DatabaseSpecific  map[string]any `json:"database_specific"`
	} `json:"affected"`
	DatabaseSpecific map[string]any `json:"database_specific"`
	References       []struct {
		Type string `json:"type"`
		URL  string `json:"url"`
	} `json:"references"`
}

// OSV looks up packages in OSV.dev (querybatch, then cached details).
// The result maps the index in pkgs to its vulnerabilities.
func (c *Client) OSV(ctx context.Context, pkgs []Package) (map[int][]Vuln, error) {
	out := map[int][]Vuln{}
	if len(pkgs) == 0 {
		return out, nil
	}
	start := time.Now()
	ids, err := c.osvBatch(ctx, pkgs)
	if err != nil {
		return nil, err
	}
	nIDs := 0
	for _, l := range ids {
		nIDs += len(l)
	}
	c.info("OSV: %d packages looked up, %d with %d known vulnerabilities (%s)", len(pkgs), len(ids), nIDs, time.Since(start).Round(100*time.Millisecond))
	start = time.Now()

	// Load each distinct record once, in parallel. Most come from the cache
	// after the first scan.
	uniq := map[string]bool{}
	var todo []string
	for _, list := range ids {
		for _, id := range list {
			if !uniq[id] {
				uniq[id] = true
				todo = append(todo, id)
			}
		}
	}
	recs := make(map[string]*osvRecord, len(todo))
	var (
		mu     sync.Mutex
		errs   []error
		failed int
	)
	if len(todo) > 0 {
		k := c.newCounter("OSV: loading vulnerability records", len(todo))
		jobs := make(chan string)
		var wg sync.WaitGroup
		for range min(osvWorkers, len(todo)) {
			wg.Go(func() {
				for id := range jobs {
					rec, err := c.osvDetail(ctx, id)
					mu.Lock()
					if err != nil {
						failed++
						if len(errs) < 3 {
							errs = append(errs, err)
						}
					} else {
						recs[id] = rec
					}
					mu.Unlock()
					k.add()
				}
			})
		}
	feed:
		for _, id := range todo {
			select {
			case jobs <- id:
			case <-ctx.Done():
				break feed
			}
		}
		close(jobs)
		wg.Wait()
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	c.status("")
	if len(todo) > 0 {
		c.info("OSV: %d vulnerability records loaded (%s)", len(todo)-failed, time.Since(start).Round(100*time.Millisecond))
	}

	for idx, list := range ids {
		for _, id := range list {
			rec := recs[id]
			if rec == nil {
				// Still report the ID so a vulnerability is not silently dropped.
				out[idx] = append(out[idx], Vuln{ID: id, Severity: finding.Medium})
				continue
			}
			out[idx] = append(out[idx], toVuln(rec, pkgs[idx]))
		}
	}
	if failed > 0 {
		c.warn(fmt.Sprintf("osv: %d vulnerability details could not be loaded: %v", failed, errors.Join(errs...)))
	}
	return out, nil
}

// osvWorkers is how many vulnerability records are fetched at once.
const osvWorkers = 16

// osvBatch runs querybatch in chunks, following page tokens. Each chunk's
// answer is cached by the hash of its request.
func (c *Client) osvBatch(ctx context.Context, pkgs []Package) (map[int][]string, error) {
	out := map[int][]string{}
	var starts []int
	for start := 0; start < len(pkgs); start += osvBatchSize {
		starts = append(starts, start)
	}
	var (
		mu       sync.Mutex
		firstErr error
		done     int64
	)
	label := "OSV: looking up packages"
	c.progress().Task(label, 0, int64(len(pkgs)), false)
	jobs := make(chan int)
	var wg sync.WaitGroup
	for range min(osvBatchWorkers, len(starts)) {
		wg.Go(func() {
			for start := range jobs {
				end := min(start+osvBatchSize, len(pkgs))
				queries := make([]osvQuery, 0, end-start)
				for _, p := range pkgs[start:end] {
					queries = append(queries, osvQuery{Package: osvPkg{Name: p.Name, Ecosystem: p.Ecosystem}, Version: p.Version})
				}
				res, err := c.osvBatchChunk(ctx, queries)
				mu.Lock()
				if err != nil {
					if firstErr == nil {
						firstErr = err
					}
				} else {
					for i, list := range res {
						if len(list) > 0 {
							out[start+i] = list
						}
					}
				}
				done += int64(end - start)
				c.progress().Task(label, done, int64(len(pkgs)), false)
				mu.Unlock()
			}
		})
	}
feed:
	for _, s := range starts {
		select {
		case jobs <- s:
		case <-ctx.Done():
			break feed
		}
	}
	close(jobs)
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if firstErr != nil {
		return nil, firstErr
	}
	return out, nil
}

// osvBatchWorkers is how many querybatch requests run at once.
const osvBatchWorkers = 4

func (c *Client) osvBatchChunk(ctx context.Context, queries []osvQuery) ([][]string, error) {
	body, err := json.Marshal(map[string]any{"queries": queries})
	if err != nil {
		return nil, err
	}
	name := hashKey("osv-batch", body)
	now := time.Now()
	cached, m := c.readCache(name)
	useCache := cached != nil && (c.offline || now.Sub(m.Fetched) < c.ttl()) && !c.forced()
	if cached != nil && c.cfg.Feeds.Mode == "always" && !c.offline {
		c.mu.Lock()
		useCache = c.fetched[name]
		c.mu.Unlock()
	}
	if useCache {
		var ids [][]string
		if json.Unmarshal(cached, &ids) == nil && len(ids) == len(queries) {
			return ids, nil
		}
	}
	if c.offline {
		return nil, fmt.Errorf("osv: %w (offline mode)", ErrNotCached)
	}

	result := make([][]string, len(queries))
	pending := make([]int, len(queries))
	for i := range pending {
		pending[i] = i
	}
	for round := 0; len(pending) > 0 && round < 50; round++ {
		var qs []osvQuery
		for _, i := range pending {
			qs = append(qs, queries[i])
		}
		b, _ := json.Marshal(map[string]any{"queries": qs})
		resp, _, status, err := c.request(ctx, http.MethodPost, strings.TrimRight(c.cfg.Feeds.OSVURL, "/")+"/v1/querybatch", b, nil, "")
		if err == nil && status != http.StatusOK {
			err = fmt.Errorf("HTTP %d: %s", status, strings.TrimSpace(string(resp[:min(len(resp), 200)])))
		}
		if err != nil {
			if cached != nil && !errors.Is(err, context.Canceled) {
				var ids [][]string
				if json.Unmarshal(cached, &ids) == nil && len(ids) == len(queries) {
					c.warn(fmt.Sprintf("osv: query failed (%v), using cached answer from %s ago", err, age(now.Sub(m.Fetched))))
					return ids, nil
				}
			}
			return nil, fmt.Errorf("osv querybatch: %w", err)
		}
		var br osvBatchResp
		if err := json.Unmarshal(resp, &br); err != nil {
			return nil, fmt.Errorf("osv querybatch: %w", err)
		}
		if len(br.Results) != len(pending) {
			return nil, fmt.Errorf("osv querybatch: got %d results for %d queries", len(br.Results), len(pending))
		}
		var next []int
		for k, r := range br.Results {
			i := pending[k]
			for _, v := range r.Vulns {
				result[i] = append(result[i], v.ID)
			}
			if r.NextPageToken != "" {
				queries[i].PageToken = r.NextPageToken
				next = append(next, i)
			}
		}
		pending = next
	}
	for i := range queries {
		queries[i].PageToken = ""
	}
	c.markFetched(name)
	if enc, err := json.Marshal(result); err == nil {
		_ = c.writeCache(name, enc, meta{URL: c.cfg.Feeds.OSVURL + "/v1/querybatch", Fetched: now})
	}
	return result, nil
}

func (c *Client) forced() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.force
}

// osvDetail returns one vulnerability record, cached for a week.
func (c *Client) osvDetail(ctx context.Context, id string) (*osvRecord, error) {
	name := "osv-vuln-" + id
	data, m := c.readCache(name)
	if data != nil && (c.offline || time.Since(m.Fetched) < osvDetailTTL) {
		var rec osvRecord
		if json.Unmarshal(data, &rec) == nil {
			return &rec, nil
		}
	}
	if c.offline {
		return nil, fmt.Errorf("osv %s: %w", id, ErrNotCached)
	}
	url := strings.TrimRight(c.cfg.Feeds.OSVURL, "/") + "/v1/vulns/" + id
	body, hdr, status, err := c.request(ctx, http.MethodGet, url, nil, nil, "")
	if err == nil && status != http.StatusOK {
		err = fmt.Errorf("HTTP %d", status)
	}
	if err != nil {
		if data != nil {
			var rec osvRecord
			if json.Unmarshal(data, &rec) == nil {
				return &rec, nil
			}
		}
		return nil, fmt.Errorf("osv %s: %w", id, err)
	}
	var rec osvRecord
	if err := json.Unmarshal(body, &rec); err != nil {
		return nil, fmt.Errorf("osv %s: %w", id, err)
	}
	_ = c.writeCache(name, body, meta{URL: url, Fetched: time.Now(), ETag: hdr.Get("ETag")})
	return &rec, nil
}

// ecosystemMatch compares OSV ecosystems, tolerating release suffixes
// ("Debian:12" matches "Debian:12" and "Debian").
func ecosystemMatch(a, b string) bool {
	if a == b {
		return true
	}
	ab, _, _ := strings.Cut(a, ":")
	bb, _, _ := strings.Cut(b, ":")
	return strings.EqualFold(ab, bb)
}

// toVuln converts an OSV record for the queried package.
func toVuln(rec *osvRecord, p Package) Vuln {
	v := Vuln{ID: rec.ID, Summary: rec.Summary}
	seen := map[string]bool{rec.ID: true}
	for _, a := range append(append([]string{}, rec.Aliases...), rec.Upstream...) {
		if !seen[a] {
			seen[a] = true
			v.Aliases = append(v.Aliases, a)
		}
	}
	if v.Summary == "" {
		v.Summary = firstLine(rec.Details)
	}
	if t, err := time.Parse(time.RFC3339, rec.Published); err == nil {
		v.Published = t
	}
	for _, r := range rec.References {
		if r.URL != "" && len(v.References) < 10 {
			v.References = append(v.References, r.URL)
		}
	}

	// Severity: CVSS vectors first, then vendor words.
	sev := finding.None
	score := 0.0
	words := []string{}
	consider := func(typ, s string) {
		switch {
		case strings.HasPrefix(typ, "CVSS_V3"):
			if sc, ok := CVSS3Score(s); ok && sc > score {
				score = sc
			}
		case typ == "Ubuntu" || typ == "Debian":
			words = append(words, s)
		}
	}
	for _, s := range rec.Severity {
		consider(s.Type, s.Score)
	}
	for _, a := range rec.Affected {
		if a.Package.Name != p.Name && a.Package.Name != "" && !ecosystemMatch(a.Package.Ecosystem, p.Ecosystem) {
			continue
		}
		for _, s := range a.Severity {
			consider(s.Type, s.Score)
		}
		for _, m := range []map[string]any{a.DatabaseSpecific, a.EcosystemSpecific} {
			if w, ok := m["severity"].(string); ok {
				words = append(words, w)
			}
			if w, ok := m["urgency"].(string); ok {
				words = append(words, w)
			}
		}
	}
	if w, ok := rec.DatabaseSpecific["severity"].(string); ok {
		words = append(words, w)
	}
	if score > 0 {
		v.CVSS = score
		sev = ScoreSeverity(score)
	}
	if sev == finding.None {
		for _, w := range words {
			if ws := WordSeverity(w); ws > sev {
				sev = ws
			}
		}
	}
	if sev == finding.None {
		sev = finding.Medium
	}
	v.Severity = sev
	v.Fixed = fixedVersion(rec, p)
	return v
}

// fixedVersion returns the first "fixed" event for the queried package.
func fixedVersion(rec *osvRecord, p Package) string {
	var fallback string
	for _, a := range rec.Affected {
		nameOK := a.Package.Name == p.Name
		ecoOK := ecosystemMatch(a.Package.Ecosystem, p.Ecosystem)
		for _, r := range a.Ranges {
			if r.Type == "GIT" {
				continue
			}
			for _, ev := range r.Events {
				f, ok := ev["fixed"].(string)
				if !ok || f == "" {
					continue
				}
				if nameOK && a.Package.Ecosystem == p.Ecosystem {
					return f
				}
				if nameOK && ecoOK && fallback == "" {
					fallback = f
				}
			}
		}
	}
	return fallback
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	if len(s) > 200 {
		s = s[:197] + "..."
	}
	return s
}

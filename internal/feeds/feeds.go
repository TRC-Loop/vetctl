// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

// Package feeds fetches and caches vulnerability and threat data: OSV.dev,
// the Arch security tracker, CISA KEV, EPSS, endoflife.date and IP blocklists.
//
// Feed modes (feeds.mode):
//
//	cached    use the disk cache while it is younger than feeds.ttl (default)
//	always    refetch every feed once per run
//	schedule  never fetch during a scan; "vetctl feeds update" refreshes the cache
//
// OSV lookups depend on the installed packages, so they are cached per query
// and per vulnerability ID and may use the network in every mode except offline.
package feeds

import (
	"net/http"
	"regexp"
	"sync"
	"time"

	"github.com/TRC-Loop/vetctl/internal/config"
	"github.com/TRC-Loop/vetctl/internal/finding"
	"github.com/TRC-Loop/vetctl/internal/scan"
)

// Client fetches feeds with a disk cache in general.cache_dir/feeds.
type Client struct {
	cfg     *config.Config
	http    *http.Client
	offline bool

	mu       sync.Mutex
	force    bool            // UpdateAll: ignore TTL and mode
	fetched  map[string]bool // names fetched in this process (mode "always")
	warnings []string
	memo     map[string]any
	prog     Progress
}

// New creates a client. offline forbids network access (cache only).
func New(cfg *config.Config, client *http.Client, offline bool) *Client {
	if client == nil {
		client = &http.Client{Timeout: cfg.Feeds.Timeout.Duration}
	}
	return &Client{cfg: cfg, http: client, offline: offline, fetched: map[string]bool{}, memo: map[string]any{}}
}

// Shared returns the scan wide client.
func Shared(env *scan.Env) *Client {
	v, _ := env.Memo("feeds.client", func() (any, error) {
		return New(env.Config, env.HTTP, env.Opts.Offline || env.Config.Feeds.Offline), nil
	})
	return v.(*Client)
}

// Warnings returns problems that did not stop a feed from loading, e.g.
// "KEV: fetch failed, using cache from 3d ago".
func (c *Client) Warnings() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.warnings...)
}

func (c *Client) warn(msg string) {
	c.mu.Lock()
	c.warnings = append(c.warnings, msg)
	c.mu.Unlock()
}

// Package is one package to look up in OSV.
type Package struct {
	Ecosystem string
	Name      string
	Version   string
}

// Vuln is a vulnerability record.
type Vuln struct {
	ID         string           `json:"id"`
	Aliases    []string         `json:"aliases,omitempty"` // includes CVE IDs
	Summary    string           `json:"summary,omitempty"`
	Severity   finding.Severity `json:"severity"`
	CVSS       float64          `json:"cvss,omitempty"`
	Fixed      string           `json:"fixed,omitempty"` // first fixed version for the queried package, if known
	References []string         `json:"references,omitempty"`
	Published  time.Time        `json:"published,omitzero"`
}

var cveRe = regexp.MustCompile(`CVE-\d{4}-\d{4,}`)

// CVEs returns the CVE IDs of v (its ID and aliases), de-duplicated.
// IDs like DEBIAN-CVE-2024-1234 or UBUNTU-CVE-2024-1234 yield the CVE.
func (v Vuln) CVEs() []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range append([]string{v.ID}, v.Aliases...) {
		if m := cveRe.FindString(s); m != "" && !seen[m] {
			seen[m] = true
			out = append(out, m)
		}
	}
	return out
}

// Status describes one cached feed.
type Status struct {
	Name    string    `json:"name"`
	URL     string    `json:"url"`
	Fetched time.Time `json:"fetched,omitzero"`
	Size    int64     `json:"size"`
	Fresh   bool      `json:"fresh"`
}

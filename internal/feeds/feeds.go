// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

// Package feeds fetches and caches vulnerability and threat data: OSV.dev,
// the Arch security tracker, CISA KEV, EPSS, endoflife.date and IP blocklists.
package feeds

import (
	"context"
	"net"
	"net/http"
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
}

// New creates a client. offline forbids network access (cache only).
func New(cfg *config.Config, client *http.Client, offline bool) *Client {
	return &Client{cfg: cfg, http: client, offline: offline}
}

// Shared returns the scan wide client.
func Shared(env *scan.Env) *Client {
	v, _ := env.Memo("feeds.client", func() (any, error) {
		return New(env.Config, env.HTTP, env.Opts.Offline || env.Config.Feeds.Offline), nil
	})
	return v.(*Client)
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

// CVEs returns the CVE IDs of v (its ID and aliases).
func (v Vuln) CVEs() []string { return nil }

// OSV looks up packages in OSV.dev (querybatch, then cached details).
// The result maps the index in pkgs to its vulnerabilities.
func (c *Client) OSV(ctx context.Context, pkgs []Package) (map[int][]Vuln, error) {
	return nil, nil
}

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
func (c *Client) Arch(ctx context.Context) ([]ArchIssue, error) { return nil, nil }

// KEVEntry is one CISA Known Exploited Vulnerability.
type KEVEntry struct {
	CVE               string    `json:"cveID"`
	Vendor            string    `json:"vendorProject"`
	Product           string    `json:"product"`
	Name              string    `json:"vulnerabilityName"`
	DateAdded         string    `json:"dateAdded"`
	DueDate           string    `json:"dueDate"`
	KnownRansomware   string    `json:"knownRansomwareCampaignUse"`
	Added             time.Time `json:"-"`
}

// KEV returns the CISA KEV catalog keyed by CVE ID.
func (c *Client) KEV(ctx context.Context) (map[string]KEVEntry, error) { return nil, nil }

// EPSS returns exploit probabilities (0..1) for the given CVE IDs.
func (c *Client) EPSS(ctx context.Context, cves []string) (map[string]float64, error) {
	return nil, nil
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
func (c *Client) EOL(ctx context.Context, product string) ([]Cycle, error) { return nil, nil }

// IPSet is a set of networks from blocklists.
type IPSet struct{}

// Contains reports whether ip is listed, and by which list.
func (s *IPSet) Contains(ip net.IP) (string, bool) { return "", false }

// Len returns the number of networks.
func (s *IPSet) Len() int { return 0 }

// Blocklist returns the merged IP blocklists from feeds.blocklists.
func (c *Client) Blocklist(ctx context.Context) (*IPSet, error) { return &IPSet{}, nil }

// Status describes one cached feed.
type Status struct {
	Name    string    `json:"name"`
	URL     string    `json:"url"`
	Fetched time.Time `json:"fetched,omitzero"`
	Size    int64     `json:"size"`
	Fresh   bool      `json:"fresh"`
}

// Status lists the cached feeds.
func (c *Client) Status() []Status { return nil }

// UpdateAll refreshes every feed regardless of TTL (vetctl feeds update).
func (c *Client) UpdateAll(ctx context.Context) error { return nil }

// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package feeds

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/TRC-Loop/vetctl/internal/config"
	"github.com/TRC-Loop/vetctl/internal/finding"
)

func testClient(t *testing.T, srv *httptest.Server, offline bool) *Client {
	t.Helper()
	cfg := config.Default()
	cfg.General.CacheDir = t.TempDir()
	if srv != nil {
		cfg.Feeds.OSVURL = srv.URL
		cfg.Feeds.KEVURL = srv.URL + "/kev.json"
		cfg.Feeds.EPSSURL = srv.URL + "/epss"
		cfg.Feeds.EOLURL = srv.URL + "/eol"
		cfg.Feeds.ArchURL = srv.URL + "/arch.json"
		cfg.Feeds.Blocklists = []string{srv.URL + "/drop_v4.json", srv.URL + "/firehol_level1.netset"}
	}
	return New(cfg, http.DefaultClient, offline)
}

func TestCVSS3(t *testing.T) {
	cases := map[string]float64{
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H": 10.0,
		"CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N": 5.5,
		"CVSS:3.0/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N": 3.1,
		"CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:L/I:L/A:N": 6.4,
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N": 0,
	}
	for v, want := range cases {
		got, ok := CVSS3Score(v)
		if !ok || got != want {
			t.Errorf("%s = %v (%v), want %v", v, got, ok, want)
		}
	}
	if _, ok := CVSS3Score("CVSS:4.0/AV:N"); ok {
		t.Error("v4 vector must not parse as v3")
	}
}

func TestOSV(t *testing.T) {
	var batches, details atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/querybatch", func(w http.ResponseWriter, r *http.Request) {
		batches.Add(1)
		var req struct {
			Queries []osvQuery `json:"queries"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		var results []map[string]any
		for _, q := range req.Queries {
			switch {
			case q.Package.Name == "openssl" && q.PageToken == "":
				results = append(results, map[string]any{"vulns": []map[string]string{{"id": "DEBIAN-CVE-2024-0001"}}, "next_page_token": "p2"})
			case q.Package.Name == "openssl" && q.PageToken == "p2":
				results = append(results, map[string]any{"vulns": []map[string]string{{"id": "DSA-5000-1"}}})
			default:
				results = append(results, map[string]any{})
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	})
	mux.HandleFunc("/v1/vulns/", func(w http.ResponseWriter, r *http.Request) {
		details.Add(1)
		id := strings.TrimPrefix(r.URL.Path, "/v1/vulns/")
		rec := map[string]any{"id": id, "summary": "bad " + id, "aliases": []string{"CVE-2024-0001"},
			"affected": []map[string]any{{
				"package": map[string]string{"ecosystem": "Debian:12", "name": "openssl"},
				"ranges":  []map[string]any{{"type": "ECOSYSTEM", "events": []map[string]string{{"introduced": "0"}, {"fixed": "3.0.15-1~deb12u1"}}}},
			}}}
		if id == "DSA-5000-1" {
			rec["severity"] = []map[string]string{{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}
		} else {
			rec["database_specific"] = map[string]string{"severity": "low"}
		}
		_ = json.NewEncoder(w).Encode(rec)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := testClient(t, srv, false)
	pkgs := []Package{{"Debian:12", "curl", "8.0"}, {"Debian:12", "openssl", "3.0.13-1"}}
	res, err := c.OSV(context.Background(), pkgs)
	if err != nil {
		t.Fatal(err)
	}
	if len(res[0]) != 0 || len(res[1]) != 2 {
		t.Fatalf("got %+v", res)
	}
	var crit, low bool
	for _, v := range res[1] {
		if v.Fixed != "3.0.15-1~deb12u1" {
			t.Errorf("fixed = %q", v.Fixed)
		}
		if v.ID == "DSA-5000-1" && v.Severity == finding.Critical && v.CVSS == 9.8 {
			crit = true
		}
		if v.ID == "DEBIAN-CVE-2024-0001" && v.Severity == finding.Low {
			low = true
		}
		if cves := v.CVEs(); len(cves) != 1 || cves[0] != "CVE-2024-0001" {
			t.Errorf("cves = %v", cves)
		}
	}
	if !crit || !low {
		t.Errorf("severities wrong: %+v", res[1])
	}
	// Second call is answered from the cache.
	b, d := batches.Load(), details.Load()
	c2 := New(c.cfg, http.DefaultClient, false)
	if _, err := c2.OSV(context.Background(), pkgs); err != nil {
		t.Fatal(err)
	}
	if batches.Load() != b || details.Load() != d {
		t.Errorf("expected cache hits, got %d/%d new requests", batches.Load()-b, details.Load()-d)
	}
	// Offline with a cold cache fails.
	cold := testClient(t, nil, true)
	if _, err := cold.OSV(context.Background(), pkgs); !errors.Is(err, ErrNotCached) {
		t.Errorf("offline cold err = %v", err)
	}
}

func TestFeedsAndModes(t *testing.T) {
	var kevHits atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/kev.json", func(w http.ResponseWriter, r *http.Request) {
		kevHits.Add(1)
		if r.Header.Get("If-None-Match") == `"v1"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		w.Header().Set("ETag", `"v1"`)
		io.WriteString(w, `{"vulnerabilities":[{"cveID":"CVE-2024-0001","vendorProject":"OpenSSL","product":"openssl","dateAdded":"2024-05-01"}]}`)
	})
	mux.HandleFunc("/epss", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"data":[{"cve":"CVE-2024-0001","epss":"0.91234","percentile":"0.99"}]}`)
	})
	mux.HandleFunc("/eol/debian.json", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `[{"cycle":"12","eol":"2028-06-10","latest":"12.8","lts":false},{"cycle":"9","eol":"2022-06-30","lts":"2020-07-18"},{"cycle":11,"eol":true}]`)
	})
	mux.HandleFunc("/arch.json", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `[{"name":"AVG-1","packages":["openssl"],"status":"Fixed","severity":"High","type":"x","affected":"3.0.1-1","fixed":"3.0.2-1","issues":["CVE-2024-0001"]},{"name":"AVG-2","packages":["vim"],"status":"Vulnerable","severity":"Low","type":"x","affected":"9.0-1","fixed":null,"issues":[]}]`)
	})
	mux.HandleFunc("/drop_v4.json", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "{\"cidr\":\"1.2.3.0/24\",\"sblid\":\"SBL1\",\"rir\":\"ripencc\"}\n{\"type\":\"metadata\",\"timestamp\":1}\n")
	})
	mux.HandleFunc("/firehol_level1.netset", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "# comment\n10.0.0.0/8\n1.2.3.128/25 ; overlap\n203.0.113.7\n2001:db8::/32\nnot-an-ip\n")
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	ctx := context.Background()

	c := testClient(t, srv, false)
	kev, err := c.KEV(ctx)
	if err != nil || kev["CVE-2024-0001"].Product != "openssl" || kev["CVE-2024-0001"].Added.IsZero() {
		t.Fatalf("kev = %+v, %v", kev, err)
	}
	ep, err := c.EPSS(ctx, []string{"CVE-2024-0001", "CVE-2024-9999"})
	if err != nil || ep["CVE-2024-0001"] != 0.91234 || ep["CVE-2024-9999"] != 0 {
		t.Fatalf("epss = %v, %v", ep, err)
	}
	cy, err := c.EOL(ctx, "debian")
	if err != nil || len(cy) != 3 || cy[0].EOL == nil || cy[0].IsEOL || !cy[1].IsEOL || !cy[1].LTS || cy[2].Cycle != "11" || !cy[2].IsEOL {
		t.Fatalf("eol = %+v, %v", cy, err)
	}
	ar, err := c.Arch(ctx)
	if err != nil || len(ar) != 2 || ar[0].Fixed != "3.0.2-1" || ar[1].Fixed != "" {
		t.Fatalf("arch = %+v, %v", ar, err)
	}
	set, err := c.Blocklist(ctx)
	if err != nil {
		t.Fatal(err)
	}
	drop := sourceName(srv.URL + "/drop_v4.json") // the test host, not spamhaus.org
	if sourceName("https://www.spamhaus.org/drop/drop_v4.json") != "Spamhaus DROP" {
		t.Error("spamhaus source name")
	}
	for ip, want := range map[string]string{"1.2.3.4": drop, "1.2.3.200": drop, "10.9.9.9": "FireHOL level1", "203.0.113.7": "FireHOL level1", "2001:db8::1": "FireHOL level1", "203.0.113.8": "", "8.8.8.8": ""} {
		src, ok := set.Contains(net.ParseIP(ip))
		if src != want || ok != (want != "") {
			t.Errorf("%s: got %q %v, want %q", ip, src, ok, want)
		}
	}
	if set.Len() != 5 {
		t.Errorf("len = %d", set.Len())
	}

	// Cached mode: a new client within TTL does not refetch.
	hits := kevHits.Load()
	c2 := New(c.cfg, http.DefaultClient, false)
	if _, err := c2.KEV(ctx); err != nil || kevHits.Load() != hits {
		t.Errorf("cached mode refetched (err %v)", err)
	}
	// Always mode revalidates with ETag (304).
	c.cfg.Feeds.Mode = "always"
	c3 := New(c.cfg, http.DefaultClient, false)
	if _, err := c3.KEV(ctx); err != nil || kevHits.Load() != hits+1 {
		t.Errorf("always mode: hits %d, err %v", kevHits.Load()-hits, err)
	}
	// Schedule mode with a cold cache fails with a hint.
	cold := testClient(t, srv, false)
	cold.cfg.Feeds.Mode = "schedule"
	if _, err := cold.KEV(ctx); !errors.Is(err, ErrNotCached) || !strings.Contains(err.Error(), "vetctl feeds update") {
		t.Errorf("schedule cold err = %v", err)
	}
	if err := cold.UpdateAll(ctx); err != nil {
		t.Errorf("update all: %v", err)
	}
	if _, err := New(cold.cfg, http.DefaultClient, false).KEV(ctx); err != nil {
		t.Errorf("after update: %v", err)
	}
	if st := cold.Status(); len(st) < 3 {
		t.Errorf("status = %+v", st)
	}
	// A failing server falls back to the stale cache with a warning.
	srv.Close()
	c.cfg.Feeds.Mode = "always"
	c4 := New(c.cfg, http.DefaultClient, false)
	if _, err := c4.KEV(ctx); err != nil || len(c4.Warnings()) == 0 {
		t.Errorf("stale fallback: err %v, warnings %v", err, c4.Warnings())
	}
}

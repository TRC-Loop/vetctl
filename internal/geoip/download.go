// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package geoip

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/TRC-Loop/vetctl/internal/config"
	"github.com/TRC-Loop/vetctl/internal/report"
)

// ErrNotConfigured means no GeoIP provider or database is configured.
var ErrNotConfigured = errors.New("geoip: no provider configured (logins.geoip.provider)")

// maxDownload caps a database download.
const maxDownload = 512 << 20

// Endpoints, overridable in tests.
var (
	dbipURL    = "https://download.db-ip.com/free/dbip-country-lite-%s.mmdb.gz"
	maxmindURL = "https://download.maxmind.com/geoip/databases/GeoLite2-Country/download?suffix=tar.gz"
	ipinfoURL  = "https://ipinfo.io/data/ipinfo_lite.mmdb"
	now        = time.Now
)

// Attribution returns the attribution text the provider's license requires.
func Attribution(provider string) string {
	switch provider {
	case "dbip":
		return "IP geolocation by DB-IP (https://db-ip.com), CC BY 4.0"
	case "maxmind":
		return "This product includes GeoLite2 data created by MaxMind (https://www.maxmind.com)"
	case "ipinfo":
		return "IP address data powered by IPinfo (https://ipinfo.io)"
	}
	return ""
}

// Ensure returns the path of an up to date database for the configured
// provider, downloading it into cacheDir when missing or older than max_age.
// With offline set it only returns an existing file. When a refresh fails
// but an older copy exists, the older copy is returned.
func Ensure(ctx context.Context, cfg config.GeoIP, cacheDir string, client *http.Client, offline bool) (string, error) {
	if cfg.Database != "" {
		if _, err := os.Stat(cfg.Database); err != nil {
			return "", fmt.Errorf("geoip: logins.geoip.database: %w", err)
		}
		return cfg.Database, nil
	}
	if cfg.Provider == "" {
		return "", ErrNotConfigured
	}
	path := filepath.Join(cacheDir, "geoip", cfg.Provider+"-country.mmdb")
	maxAge := cfg.MaxAge.Duration
	if maxAge <= 0 {
		maxAge = 30 * 24 * time.Hour
	}
	st, statErr := os.Stat(path)
	if statErr == nil && (offline || now().Sub(st.ModTime()) < maxAge) {
		return path, nil
	}
	if offline {
		return "", fmt.Errorf("geoip: %s database not downloaded yet and offline mode is on", cfg.Provider)
	}
	if client == nil {
		client = http.DefaultClient
	}
	data, err := download(ctx, cfg, client)
	if err == nil {
		if _, perr := FromBytes(data); perr != nil {
			err = fmt.Errorf("downloaded file is not a valid database: %w", perr)
		}
	}
	if err == nil {
		if err = os.MkdirAll(filepath.Dir(path), 0o750); err == nil {
			err = report.AtomicWrite(path, data, 0o640)
		}
	}
	if err != nil {
		if statErr == nil {
			return path, nil // keep using the older copy
		}
		return "", fmt.Errorf("geoip: %s: %w", cfg.Provider, err)
	}
	return path, nil
}

func download(ctx context.Context, cfg config.GeoIP, client *http.Client) ([]byte, error) {
	switch cfg.Provider {
	case "dbip":
		t := now().UTC()
		var lastErr error
		for _, month := range []string{t.Format("2006-01"), t.AddDate(0, -1, 0).Format("2006-01")} {
			gz, err := fetch(ctx, client, fmt.Sprintf(dbipURL, month), nil)
			if err != nil {
				lastErr = err
				continue
			}
			return gunzip(gz)
		}
		return nil, lastErr
	case "maxmind":
		if cfg.AccountID == "" || cfg.LicenseKey == "" {
			return nil, errors.New("account_id and license_key are required")
		}
		tgz, err := fetch(ctx, client, maxmindURL, func(r *http.Request) { r.SetBasicAuth(cfg.AccountID, cfg.LicenseKey) })
		if err != nil {
			return nil, err
		}
		return mmdbFromTarGz(tgz)
	case "ipinfo":
		if cfg.Token == "" {
			return nil, errors.New("token is required")
		}
		return fetch(ctx, client, ipinfoURL+"?token="+url.QueryEscape(cfg.Token), nil)
	}
	return nil, fmt.Errorf("unknown provider %q", cfg.Provider)
}

func fetch(ctx context.Context, client *http.Client, u string, mod func(*http.Request)) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	if mod != nil {
		mod(req)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, redact(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("download failed: HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, maxDownload))
}

// redact strips query strings (which may hold a token) from URL errors.
func redact(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		if i := strings.IndexByte(ue.URL, '?'); i >= 0 {
			ue.URL = ue.URL[:i] + "?..."
		}
		return ue
	}
	return err
}

func gunzip(b []byte) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	return io.ReadAll(io.LimitReader(zr, maxDownload))
}

func mmdbFromTarGz(b []byte) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	tr := tar.NewReader(zr)
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return nil, errors.New("no .mmdb file in archive")
		}
		if err != nil {
			return nil, err
		}
		if h.Typeflag == tar.TypeReg && strings.HasSuffix(h.Name, ".mmdb") {
			return io.ReadAll(io.LimitReader(tr, maxDownload))
		}
	}
}

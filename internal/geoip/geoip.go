// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

// Package geoip reads MaxMind DB (MMDB) country databases and downloads
// them from DB-IP Lite, MaxMind GeoLite2 or IPinfo Lite.
package geoip

import (
	"context"
	"errors"
	"net"
	"net/http"

	"github.com/TRC-Loop/vetctl/internal/config"
)

// DB is an open MMDB file.
type DB struct{}

// Open reads an MMDB file.
func Open(path string) (*DB, error) { return nil, errors.New("geoip: not implemented") }

// Country returns the ISO 3166-1 alpha-2 country code for ip ("" if unknown).
func (d *DB) Country(ip net.IP) (string, error) { return "", nil }

// Ensure returns the path of an up to date database for the configured
// provider, downloading it into cacheDir when missing or older than max_age.
// With offline set it only returns an existing file.
func Ensure(ctx context.Context, cfg config.GeoIP, cacheDir string, client *http.Client, offline bool) (string, error) {
	return "", errors.New("geoip: not implemented")
}

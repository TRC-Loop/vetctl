// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

// Package selfupdate downloads, verifies and installs a new vetctl binary.
// Every download is checked against a minisign signature before it touches
// the disk, and the version is read from the signed trusted comment.
package selfupdate

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/TRC-Loop/vetctl/internal/minisign"
)

// PublicKey is the vetctl release signing key (minisign, Ed25519), so source
// builds verify updates too. Release builds set it again with -ldflags
// "-X github.com/TRC-Loop/vetctl/internal/selfupdate.PublicKey=RW...", and
// update.public_key in the config overrides it.
var PublicKey = "RWSzGeZE4a/T5iU9Qk9D8KOw8BzfIG0FixoQ/jm/CAxYbaOaqVVpOMap"

// MaxBinarySize bounds downloads.
const MaxBinarySize = 200 << 20

// ErrNoKey means no public key is configured, so updates cannot be verified.
var ErrNoKey = errors.New("no release signing key: set update.public_key in the config or use a release build")

// AssetName returns the release file name for a platform, e.g.
// vetctl_linux_amd64 or vetctl_linux_armv7.
func AssetName(goos, goarch string) string {
	if goarch == "arm" {
		goarch = "armv7"
	}
	return "vetctl_" + goos + "_" + goarch
}

// CurrentAsset returns the asset name for the running binary.
func CurrentAsset() string { return AssetName(runtime.GOOS, runtime.GOARCH) }

// Key returns the public key to verify with: the configured one, else the
// embedded one.
func Key(configured string) (minisign.PublicKey, error) {
	k := strings.TrimSpace(configured)
	if k == "" {
		k = strings.TrimSpace(PublicKey)
	}
	if k == "" {
		return minisign.PublicKey{}, ErrNoKey
	}
	if !strings.HasPrefix(k, "RW") && !strings.Contains(k, "\n") {
		// A path to a .pub file.
		return minisign.ReadPublicKey(k)
	}
	return minisign.ParsePublicKey(k)
}

// Release is a downloaded and verified binary.
type Release struct {
	Version        string
	Asset          string
	Binary         []byte
	TrustedComment string
}

// Fetch downloads base/asset and base/asset.minisig and verifies them.
func Fetch(ctx context.Context, client *http.Client, base, asset string, pk minisign.PublicKey) (*Release, error) {
	base = strings.TrimSuffix(base, "/")
	bin, err := get(ctx, client, base+"/"+asset, MaxBinarySize)
	if err != nil {
		return nil, err
	}
	sigData, err := get(ctx, client, base+"/"+asset+".minisig", 64<<10)
	if err != nil {
		return nil, err
	}
	sig, err := minisign.VerifyBytes(pk, bin, sigData)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", asset, err)
	}
	v := VersionFromComment(sig.TrustedComment)
	if v == "" {
		return nil, fmt.Errorf("%s: signed trusted comment %q carries no version", asset, sig.TrustedComment)
	}
	return &Release{Version: v, Asset: asset, Binary: bin, TrustedComment: sig.TrustedComment}, nil
}

func get(ctx context.Context, client *http.Client, url string, limit int64) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: HTTP %d", url, resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, fmt.Errorf("GET %s: larger than %d bytes", url, limit)
	}
	return b, nil
}

// VersionFromComment extracts the version from a trusted comment such as
// "vetctl v0.2.0 linux/amd64" or "version:0.2.0 file:vetctl_linux_amd64".
func VersionFromComment(c string) string {
	fields := strings.Fields(c)
	for i, f := range fields {
		if v, ok := strings.CutPrefix(f, "version:"); ok {
			return strings.TrimPrefix(v, "v")
		}
		if f == "vetctl" && i+1 < len(fields) {
			return strings.TrimPrefix(fields[i+1], "v")
		}
	}
	return ""
}

// Compare compares dotted versions ("0.2.0", "v1.10.1-rc1"). Pre-release
// suffixes sort before the release. Returns -1, 0 or 1.
func Compare(a, b string) int {
	a, b = strings.TrimPrefix(a, "v"), strings.TrimPrefix(b, "v")
	ac, apre, _ := strings.Cut(a, "-")
	bc, bpre, _ := strings.Cut(b, "-")
	as, bs := strings.Split(ac, "."), strings.Split(bc, ".")
	for i := 0; i < max(len(as), len(bs)); i++ {
		var x, y int
		if i < len(as) {
			x, _ = strconv.Atoi(as[i])
		}
		if i < len(bs) {
			y, _ = strconv.Atoi(bs[i])
		}
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	switch {
	case apre == bpre:
		return 0
	case apre == "":
		return 1
	case bpre == "":
		return -1
	case apre < bpre:
		return -1
	}
	return 1
}

// Install replaces exe with bin atomically. The previous binary is kept as
// exe+".old". On failure the original binary is left in place.
func Install(exe string, bin []byte) error {
	if real, err := filepath.EvalSymlinks(exe); err == nil {
		exe = real
	}
	dir := filepath.Dir(exe)
	tmp, err := os.CreateTemp(dir, ".vetctl-update-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.Write(bin); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o755); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	old := exe + ".old"
	_ = os.Remove(old)
	if err := os.Link(exe, old); err != nil {
		// Hard links can fail on some filesystems; fall back to a copy.
		if err := copyFile(exe, old); err != nil {
			return fmt.Errorf("backup %s: %w", old, err)
		}
	}
	return os.Rename(name, exe)
}

func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

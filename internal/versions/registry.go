// SPDX-FileCopyrightText: 2026 Arne K.
// SPDX-License-Identifier: EUPL-1.2

package versions

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/TRC-Loop/vetctl/internal/config"
	"github.com/TRC-Loop/vetctl/internal/report"
	"github.com/TRC-Loop/vetctl/internal/scan"
)

var manifestAccept = strings.Join([]string{
	"application/vnd.oci.image.index.v1+json",
	"application/vnd.docker.distribution.manifest.list.v2+json",
	"application/vnd.oci.image.manifest.v1+json",
	"application/vnd.docker.distribution.manifest.v2+json",
}, ", ")

// Registry looks up the current digest of image tags.
type Registry struct {
	Client *http.Client
	Auth   string // anonymous, docker, config
	Creds  []config.Registry
	// DockerConfig is the path of ~/.docker/config.json for Auth "docker".
	DockerConfig string
	// Scheme is "https" unless overridden in tests.
	Scheme string

	mu     sync.Mutex
	tokens map[string]string // realm+scope -> bearer token
}

// apiHost maps docker.io to its API host.
func apiHost(registry string) string {
	if registry == "docker.io" {
		return "registry-1.docker.io"
	}
	return registry
}

// credentials returns basic auth credentials for a registry, if any.
func (r *Registry) credentials(registry string) (user, pass string) {
	switch r.Auth {
	case "config":
		for _, c := range r.Creds {
			if c.Host == registry || (registry == "docker.io" && (c.Host == "index.docker.io" || c.Host == "registry-1.docker.io")) {
				if c.Token != "" {
					return "", c.Token
				}
				return c.Username, c.Password
			}
		}
	case "docker":
		data, err := os.ReadFile(r.DockerConfig)
		if err != nil {
			return "", ""
		}
		var dc struct {
			Auths map[string]struct {
				Auth string `json:"auth"`
			} `json:"auths"`
		}
		if json.Unmarshal(data, &dc) != nil {
			return "", ""
		}
		keys := []string{registry, "https://" + registry, "https://" + registry + "/v1/"}
		if registry == "docker.io" {
			keys = append(keys, "https://index.docker.io/v1/", "index.docker.io", "registry-1.docker.io")
		}
		for _, k := range keys {
			if a, ok := dc.Auths[k]; ok && a.Auth != "" {
				raw, err := base64.StdEncoding.DecodeString(a.Auth)
				if err != nil {
					continue
				}
				u, p, _ := strings.Cut(string(raw), ":")
				return u, p
			}
		}
	}
	return "", ""
}

// Digest returns the manifest digest of ref from its registry.
func (r *Registry) Digest(ctx context.Context, ref Ref) (string, error) {
	scheme := r.Scheme
	if scheme == "" {
		scheme = "https"
	}
	u := fmt.Sprintf("%s://%s/v2/%s/manifests/%s", scheme, apiHost(ref.Registry), ref.Repo, url.PathEscape(ref.Tag))
	resp, err := r.head(ctx, u, "")
	if err != nil {
		return "", err
	}
	if resp.StatusCode == http.StatusUnauthorized {
		challenge := resp.Header.Get("WWW-Authenticate")
		token, err := r.token(ctx, ref, challenge)
		if err != nil {
			return "", err
		}
		if resp, err = r.head(ctx, u, token); err != nil {
			return "", err
		}
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%s: HTTP %d", ref.String(), resp.StatusCode)
	}
	d := resp.Header.Get("Docker-Content-Digest")
	if d == "" {
		return "", fmt.Errorf("%s: registry returned no digest", ref.String())
	}
	return d, nil
}

func (r *Registry) head(ctx context.Context, u, auth string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", manifestAccept)
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	resp, err := r.Client.Do(req)
	if err != nil {
		return nil, err
	}
	resp.Body.Close()
	return resp, nil
}

// parseChallenge parses `Bearer realm="...",service="...",scope="..."`.
func parseChallenge(h string) (scheme string, params map[string]string) {
	scheme, rest, _ := strings.Cut(strings.TrimSpace(h), " ")
	params = map[string]string{}
	for part := range strings.SplitSeq(rest, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if ok {
			params[strings.ToLower(k)] = strings.Trim(v, `"`)
		}
	}
	return strings.ToLower(scheme), params
}

func (r *Registry) token(ctx context.Context, ref Ref, challenge string) (string, error) {
	scheme, p := parseChallenge(challenge)
	user, pass := r.credentials(ref.Registry)
	if scheme == "basic" {
		if user == "" && pass == "" {
			return "", fmt.Errorf("%s: registry requires credentials (set docker.registry_auth)", ref.Registry)
		}
		return "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+pass)), nil
	}
	if scheme != "bearer" || p["realm"] == "" {
		return "", fmt.Errorf("%s: unsupported auth challenge %q", ref.Registry, challenge)
	}
	scope := p["scope"]
	if scope == "" {
		scope = "repository:" + ref.Repo + ":pull"
	}
	key := p["realm"] + "|" + p["service"] + "|" + scope
	r.mu.Lock()
	if t, ok := r.tokens[key]; ok {
		r.mu.Unlock()
		return t, nil
	}
	r.mu.Unlock()
	q := url.Values{"scope": {scope}}
	if p["service"] != "" {
		q.Set("service", p["service"])
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p["realm"]+"?"+q.Encode(), nil)
	if err != nil {
		return "", err
	}
	if user != "" || pass != "" {
		req.SetBasicAuth(user, pass)
	}
	resp, err := r.Client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%s: token request: HTTP %d", ref.Registry, resp.StatusCode)
	}
	var tr struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&tr); err != nil {
		return "", err
	}
	t := tr.Token
	if t == "" {
		t = tr.AccessToken
	}
	if t == "" {
		return "", errors.New(ref.Registry + ": empty token")
	}
	t = "Bearer " + t
	r.mu.Lock()
	if r.tokens == nil {
		r.tokens = map[string]string{}
	}
	r.tokens[key] = t
	r.mu.Unlock()
	return t, nil
}

type digestCache struct {
	Entries map[string]digestEntry `json:"entries"`
}

type digestEntry struct {
	Digest  string    `json:"digest"`
	Checked time.Time `json:"checked"`
}

// checkImageUpdates compares local image digests with the registry and
// sets Item.Update when the tag now points to a different image.
func checkImageUpdates(ctx context.Context, env *scan.Env, inv *Inventory, warn func(string, ...any)) {
	cfg := env.Config.Docker
	dockerCfg := cfg.DockerConfig
	if dockerCfg == "" {
		if home, err := os.UserHomeDir(); err == nil {
			dockerCfg = filepath.Join(home, ".docker", "config.json")
		}
	}
	client := env.HTTP
	if client == nil {
		client = http.DefaultClient
	}
	reg := &Registry{Client: client, Auth: cfg.RegistryAuth, Creds: cfg.Registries, DockerConfig: dockerCfg}
	cachePath := filepath.Join(env.Config.General.CacheDir, "registry-digests.json")
	cache := digestCache{Entries: map[string]digestEntry{}}
	if b, err := os.ReadFile(cachePath); err == nil {
		_ = json.Unmarshal(b, &cache)
		if cache.Entries == nil {
			cache.Entries = map[string]digestEntry{}
		}
	}
	changed := false
	for i := range inv.Items {
		it := &inv.Items[i]
		if it.Kind != KindImage || it.Name == "<untagged>" || len(it.digests) == 0 {
			continue
		}
		ref := ParseRef(it.Name + ":" + it.Version)
		key := ref.Registry + "/" + ref.Repo + ":" + ref.Tag
		e, ok := cache.Entries[key]
		if !ok || time.Since(e.Checked) > cfg.CacheTTL.Duration {
			d, err := reg.Digest(ctx, ref)
			if err != nil {
				warn("registry %s: %v", ref.String(), err)
				continue
			}
			e = digestEntry{Digest: d, Checked: time.Now()}
			cache.Entries[key] = e
			changed = true
		}
		if !digestKnown(it.digests, e.Digest) {
			it.Update = "newer image for tag " + ref.Tag + " (" + shortDigest(e.Digest) + ")"
		}
	}
	if changed {
		if err := os.MkdirAll(filepath.Dir(cachePath), 0o750); err == nil {
			_ = report.WriteFile(cachePath, cache, 0o640)
		}
	}
}

func digestKnown(repoDigests []string, d string) bool {
	for _, rd := range repoDigests {
		if _, digest, ok := strings.Cut(rd, "@"); ok && digest == d {
			return true
		}
	}
	return false
}

func shortDigest(d string) string {
	d = strings.TrimPrefix(d, "sha256:")
	return "sha256:" + d[:min(12, len(d))]
}

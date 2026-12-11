<!--
SPDX-FileCopyrightText: 2026 Arne K.
SPDX-License-Identifier: CC-BY-NC-4.0
-->

# Feeds and network use

vetctl only uses free, open data. This page lists every request it makes, so
you know exactly what leaves the machine.

## What is fetched

| Feed | URL | Used for | Sent |
|------|-----|----------|------|
| OSV.dev | `api.osv.dev` | package vulnerabilities (Debian, Ubuntu, RHEL family, Alpine, app dependencies) | package names, versions and ecosystem |
| Arch security tracker | `security.archlinux.org` | Arch vulnerabilities | nothing (full list download) |
| CISA KEV | `www.cisa.gov` | actively exploited CVEs | nothing (full list download) |
| EPSS | `api.first.org` | exploit probability | CVE IDs |
| endoflife.date | `endoflife.date` | end of life dates | product names (`debian`, `nginx`, ...) |
| IP blocklists | Spamhaus DROP, abuse.ch Feodo, FireHOL level 1 | outbound connection checks | nothing (full list download) |
| GeoIP database | DB-IP, MaxMind or IPinfo | login countries | your license key or token, if the provider needs one |
| Container registries | e.g. `registry-1.docker.io` | image updates in `vetctl versions` | image names and tags |
| GitHub releases | `github.com/TRC-Loop/vetctl` | `vetctl update` only | nothing |

Requests identify as `vetctl/<version>`. There is no telemetry, no account and
no phoning home. Commands that only read local state (`status`, `show`,
`diff`, `report`, `history`, `accepted`) never use the network.

## Caching

Feeds are cached in `/var/cache/vetctl/feeds`. Choose when they are refreshed:

```toml
[feeds]
mode = "cached"   # cached, always or schedule
ttl  = "12h"
```

| Mode | Behaviour |
|------|-----------|
| `cached` (default) | refresh during a scan when older than `ttl` |
| `always` | refresh on every scan |
| `schedule` | scans only read the cache; `vetctl feeds update` (or the `vetctl-feeds.timer`) refreshes it |

```sh
sudo vetctl feeds update
vetctl feeds status
```

## Offline

`vetctl scan --offline` (or `feeds.offline = true`) never touches the network
and uses whatever is cached. Checks that need missing data are reported as
errors in the report, not as passed.

## Custom sources

All feed URLs can be changed, for example to point at an internal mirror:

```toml
[feeds]
osv_url    = "https://osv-mirror.internal"
blocklists = ["https://lists.internal/drop.txt"]
```

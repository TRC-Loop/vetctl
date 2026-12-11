<!--
SPDX-FileCopyrightText: 2026 Arne K.
SPDX-License-Identifier: CC-BY-NC-4.0
-->

# Versions export

`vetctl versions` exports the version of everything installed: OS packages,
application dependencies and Docker images with their tags.

```sh
vetctl versions                          # JSON on stdout
vetctl versions -o csv -f versions.csv   # CSV file
vetctl versions -o cyclonedx > sbom.json # CycloneDX 1.6
vetctl versions -o spdx > sbom.spdx.json # SPDX 2.3
vetctl versions --deep                   # include packages inside images
```

Every entry carries a [package URL](https://github.com/package-url/purl-spec)
(`pkg:deb/debian/openssl@3.0.15-1~deb12u1?arch=amd64`), so the SBOM formats
work with other tools.

## Updates and vulnerabilities

| Flag | Adds |
|------|------|
| `--check` | available updates and known vulnerabilities |
| `--updates` | available updates only |
| `--vulns` | known vulnerabilities only |

### Package index

Checking for updates needs a package index. How vetctl gets it is configurable,
because refreshing the system index is a change to the system:

```toml
[versions]
index_mode  = "flag"   # flag, own or system
stale_after = "7d"
```

| Mode | Behaviour |
|------|-----------|
| `flag` (default) | use the system index; refresh it only when you pass `--refresh` |
| `own` | keep a separate index copy under vetctl's cache directory; the system's index is never touched |
| `system` | use the system index as is, warn when it is older than `stale_after` |

### Docker images

Image updates are found by comparing the local image digest with the
registry's current digest for the same tag. Results are cached for 12 hours.

```toml
[docker]
registry_auth = "anonymous"   # anonymous, docker (~/.docker/config.json) or config
cache_ttl     = "12h"

[[docker.registries]]         # with registry_auth = "config"
host     = "ghcr.io"
username = "me"
password = "env:GHCR_TOKEN"
```

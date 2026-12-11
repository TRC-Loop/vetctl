<!--
SPDX-FileCopyrightText: 2026 Arne K.
SPDX-License-Identifier: CC-BY-NC-4.0
-->

# Scanning specific software

Pass one or more software names to `vetctl scan` to check only those:

```sh
sudo vetctl scan nginx
sudo vetctl scan docker npm
sudo vetctl scan openssl postgresql
```

## What runs

A targeted scan runs only modules that understand targets:

| Module | With targets |
|--------|--------------|
| `vulns` | only packages, app dependencies and images whose name matches |
| `apps` | only the matching software profiles (docker, nginx, apache, npm) |
| `surface` | only sockets of matching processes and containers |

Everything else (logins, disks, drift and so on) is skipped.

## Names and aliases

Names match package and image names exactly or as a prefix followed by `-`,
`:`, `_` or `.`. `nginx` matches `nginx`, `nginx-common` and `nginx:1.27`.

| You type | Also matches |
|----------|--------------|
| `apache`, `apache2`, `httpd` | `apache2*`, `httpd*` |
| `npm`, `nginx-proxy-manager` | the `jc21/nginx-proxy-manager` image |
| `docker`, `dockerd` | `docker.io`, `docker-ce`, `containerd`, `runc` |
| `ssh`, `sshd`, `openssh` | `openssh-server`, `openssh-client` |

Any other name, like `openssl` or `redis`, works for packages and images.

## Combining with modules

`--module` and targets combine: `vetctl scan nginx --module apps` checks only
the nginx configuration, not its packages.

## Partial scans and history

Targeted scans and scans with `--module` are **partial**. They are saved to
history (`vetctl history` marks them) but never become the baseline for the
next full scan, and they never report findings as resolved: a partial scan did
not look at everything, so a missing finding proves nothing.

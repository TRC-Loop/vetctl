<!--
SPDX-FileCopyrightText: 2026 Arne K.
SPDX-License-Identifier: EUPL-1.2
-->

<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/logo/svg/vetctl-lockup-light.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/logo/svg/vetctl-lockup-dark.svg">
  <img alt="vetctl" src="assets/logo/svg/vetctl-lockup-dark.svg" width="420">
</picture>

<br>

**Lightweight, self-hosted Linux server health and security agent.**

Vulnerabilities, configuration, web servers, containers, logins, secrets, disk health<br>
and suspicious activity, checked by one static binary that never changes your system.

[![Status: pre-alpha](https://img.shields.io/badge/status-pre--alpha-orange?style=flat-square)](#project-status)
[![License: EUPL-1.2](https://img.shields.io/badge/license-EUPL--1.2-blue?style=flat-square)](LICENSE)
[![Go version](https://img.shields.io/github/go-mod/go-version/TRC-Loop/vetctl?style=flat-square&logo=go&logoColor=white)](go.mod)
[![Platform: Linux](https://img.shields.io/badge/platform-linux-lightgrey?style=flat-square&logo=linux&logoColor=white)](#supported-platforms)
[![Arch: amd64 | arm64 | armv7](https://img.shields.io/badge/arch-amd64%20%7C%20arm64%20%7C%20armv7-lightgrey?style=flat-square)](#supported-platforms)
[![REUSE](https://img.shields.io/badge/REUSE-SPDX%20headers-green?style=flat-square)](https://reuse.software)
[![Last commit](https://img.shields.io/github/last-commit/TRC-Loop/vetctl?style=flat-square)](https://github.com/TRC-Loop/vetctl/commits/main)

[Features](#what-it-checks) ·
[Targeted scans](#scan-only-what-you-care-about) ·
[Example](#what-it-looks-like) ·
[Usage](#usage) ·
[Configuration](#configuration) ·
[Platforms](#supported-platforms) ·
[Limits](#known-limits)

</div>

---

> [!WARNING]
> **vetctl is in early development.** This README describes the target design.
> Most modules are still being written, nothing is released yet, and the CLI,
> config and report format may change before the first tagged version. Do not
> rely on it to protect production systems yet.

## Why vetctl

- **One binary, no runtime.** A static Go binary for amd64, arm64 and armv7. No agent fleet, no database, no web UI required.
- **Read-only.** vetctl reports and suggests fixes. It never changes the system on its own.
- **Least privilege.** Scans run as root, then drop to an unprivileged user before writing reports or sending notifications.
- **Free, open data only.** OSV.dev, distro security trackers, CISA KEV, EPSS, endoflife.date and public IP blocklists. No accounts or license keys required.
- **Prioritised, not noisy.** A vulnerable package that is running and listening on `0.0.0.0` matters more than one that is installed and never started. Known-exploited (KEV) and likely-exploited (EPSS) CVEs rank above CVSS alone.
- **Knows your stack.** Dedicated checks for Docker, nginx, Apache and Nginx Proxy Manager, including when they run in containers.
- **Alerts on change.** Notifications only fire for new findings, deduplicated, with a way to accept a risk and record why.
- **Built for humans and scripts.** Live log and progress bar at the terminal, clean output when piped, `--json` everywhere, documented exit codes and a versioned report schema.

## What it checks

| Module     | Checks |
|------------|--------|
| `vulns`    | Installed packages (dpkg, rpm, apk, pacman) matched distro-aware, app dependencies (`go.sum`, `package-lock.json`, `requirements.txt`, `Cargo.lock`), end-of-life OS and runtimes, Docker containers and images |
| `config`   | `sshd -T` (root login, password auth, ciphers), sysctl, AppArmor/SELinux enforcing, firewall, sudoers `NOPASSWD`, unused accounts, empty passwords, automatic updates, NTP sync, permissions on sensitive paths |
| `apps`     | Docker, nginx, Apache and Nginx Proxy Manager in depth, on the host and in containers (see below) |
| `surface`  | Open ports and services listening on all interfaces, Docker bypassing ufw/firewalld, TLS certificate expiry and old protocols |
| `logins`   | Failed-login bursts, root logins, new IPs and countries (GeoIP), logins at odd hours; works alongside CrowdSec and fail2ban |
| `secrets`  | World-readable `.env` files and private keys, SSH keys without a passphrase, tokens in shell history, `authorized_keys` inventory |
| `trust`    | Package integrity (`dpkg --verify`, `rpm -V`, `pacman -Qkk`, `apk audit`), third-party repos, PPAs and AUR packages, binaries outside the package manager |
| `activity` | Drift (new ports, users, SUID binaries, cron jobs, systemd units, keys), processes running from `/tmp` or `/dev/shm`, canary files, connections to blocklisted IPs, crypto miners |
| `disk`     | S.M.A.R.T. with history and trend alerts (HDD and NVMe, RAID controllers, USB bridges), mdadm, ZFS and btrfs health, filesystem fill level |
| `ops`      | Backup freshness (restic, borg), pending reboot or kernel update, processes still using deleted libraries |

### Docker, nginx, Apache and Nginx Proxy Manager

| Software | What vetctl looks at |
|----------|----------------------|
| **Docker** | Daemon settings (`daemon.json`, live restore, userns remap, TCP socket without TLS), socket permissions, privileged containers, added capabilities, host network/PID, `docker.sock` mounted into containers, containers running as root, `:latest` and outdated images, published ports that bypass the host firewall, image vulnerabilities with `--docker-deep` |
| **nginx** | Full effective config via `nginx -T` (host or container): `server_tokens`, TLS protocols and ciphers, HSTS and security headers, `autoindex`, exposed `stub_status`, default server catch-all, certificate expiry, known CVEs for the running version |
| **Apache** | `apachectl -S`/`-M` and the config tree: `ServerTokens`/`ServerSignature`, `TraceEnable`, directory `Indexes`, exposed `mod_status`/`mod_info`, TLS protocols and ciphers, `.htaccess`/`AllowOverride`, certificate expiry, known CVEs |
| **Nginx Proxy Manager** | Detected from the `jc21/nginx-proxy-manager` container: admin UI (port 81) reachable from outside, outdated image, proxy hosts without forced SSL, HSTS or "block common exploits", expiring Let's Encrypt certificates, the generated nginx config checked like any nginx |

### Scan only what you care about

Pass software names to scan just those, including matching packages and images in the vulnerability check:

```sh
sudo vetctl scan nginx                 # only nginx: config, TLS, CVEs
sudo vetctl scan docker npm            # Docker and Nginx Proxy Manager
sudo vetctl scan --module config,disk  # only some modules
```

Deep scans are opt-in: `--docker-deep` inspects packages inside every image, `--fs-deep` walks the whole filesystem instead of the high-risk directories, and `--deep` enables both.

An optional **watcher** (`vetctl watch`, a small systemd or OpenRC service) reacts in real time to canary file access, risky logins and drift in SUID binaries, `authorized_keys` and cron.

## What it looks like

```console
$ sudo vetctl scan
[17:28:04] INFO     vulns    OSV feed loaded (cached, 2h old)
===> [17:28:05] HIGH     vulns    openssl 3.0.13: CVE-2024-XXXX (KEV, listening on 0.0.0.0:443)
[17:28:05] INFO     config   sshd -T parsed
===> [17:28:05] HIGH     config   sshd: PasswordAuthentication yes
[17:28:06] OK       disk     /dev/sda healthy
[4/10] surface  70 / 84 [###############.....] 83.33% 2s ETA 0s

Findings
  apps     MEDIUM   nginx: server_tokens on (version disclosed)
  config   HIGH     sshd: PasswordAuthentication yes
  surface  CRITICAL docker: port 5432 published, bypasses ufw
  vulns    HIGH     openssl 3.0.13: CVE-2024-XXXX (KEV, listening on 0.0.0.0:443)
  vulns    LOW      curl 8.5.0: CVE-2024-YYYY

1 critical, 2 high, 1 medium, 1 low (79 passed)
2 new, 1 resolved since last scan
Done in 3.4s
Report saved to /var/lib/vetctl/scans/2026-12-11T17-44-04.json
```

The live log and progress bar go to stderr and only appear at a terminal. Under cron or a systemd timer you get the plain findings list, and `--json` gives you the full report.

## Usage

```sh
vetctl scan [software...]  # run a scan (also what cron or the timer runs)
vetctl status              # current open findings
vetctl show <id>           # details and fix for one finding
vetctl accept <id>         # accept a risk, with a reason and optional expiry
vetctl diff                # drift since the last scan
vetctl report              # full report as text or JSON
vetctl versions            # export versions of everything: JSON, CSV, CycloneDX, SPDX
vetctl update              # self-update, verified with minisign
```

Findings have short, stable IDs such as `a3f9c1`. Every finding carries a fix command or a config diff: inline with `vetctl scan --fix`, always with `vetctl show <id>`.

### Exit codes

| Code | Meaning (default `severity` mode) |
|------|-----------------------------------|
| 0    | clean |
| 1    | low or medium findings |
| 2    | high findings |
| 3    | critical findings |
| 4 to 7 | error: runtime, usage, permission, not found |
| 130, 143 | interrupted |

Alternative modes: `findings` (0 none, 1 findings, 2 error) and `errors` (0 unless something failed).

## Configuration

vetctl runs without a config file. To change defaults, edit `/etc/vetctl/config.toml`:

```toml
[general]
keep_scans = 365

[filesystem]
extra_paths = ["/data/apps"]
paths_file  = "/etc/vetctl/paths.txt"

[surface]
allowed_public_ports = [22, 80, 443]

[notify]
threshold = "high"

[[notify.ntfy]]
url   = "https://ntfy.sh"
topic = "my-servers"
```

Notifications: ntfy, email (SMTP), Matrix and Pushover, plus a Prometheus textfile for node_exporter. Simple checks can be added as TOML rule files in `/etc/vetctl/rules.d/`.

## Supported platforms

| Distro          | Package manager | Vulnerability data |
|-----------------|-----------------|--------------------|
| Debian / Ubuntu | dpkg            | OSV.dev, Debian Security Tracker, Ubuntu USN |
| RHEL family     | rpm             | OSV.dev, Red Hat CSAF |
| Alpine          | apk             | OSV.dev, Alpine secdb |
| Arch            | pacman          | security.archlinux.org |

Architectures: `amd64`, `arm64`, `armv7`.

## Installation

Not released yet. The plan:

- a static binary plus an install script that sets up a systemd timer or a cron job, whichever the system has
- distro packages (`.deb`, `.rpm`, `.apk`, AUR) and `go install`
- releases signed with [minisign](https://jedisct1.github.io/minisign/), verified by the install script and by `vetctl update`

To build from source today:

```sh
git clone https://github.com/TRC-Loop/vetctl.git
cd vetctl
go build -o vetctl .
```

## Project status

| Area | State |
|------|-------|
| Core: config, report schema, scan engine, terminal output | in progress |
| Modules and the Docker, nginx, Apache and NPM checks | in progress |
| Watcher, notifications, self-update | planned |
| Packages and signed releases | planned |
| Documentation site | planned |
| Web panel for many agents | maybe later |

## Known limits

- If root is compromised, the agent can be made to report "all clean". vetctl is a health check, not a tamper-proof sensor.
- S.M.A.R.T. data does not reliably predict disk failures.
- vetctl is not a SIEM: Linux only, no compliance mapping and no active response.

## Contributing

Issues, ideas and pull requests are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md) first: commits are signed off (`git commit -s`, [DCO](DCO.md)) and every source file carries SPDX headers.

## License

vetctl is licensed under the [European Union Public Licence v1.2](LICENSE) (EUPL-1.2).
A German version is available in [LICENSE.de](LICENSE.de); all official language versions of the EUPL are equally valid.
Files carry [SPDX](https://spdx.dev) identifiers following the [REUSE](https://reuse.software) specification.

The vetctl name, logo and other files in [`assets/`](assets) are **not** covered by the EUPL: all rights reserved, see [LICENSES/LicenseRef-vetctl-Brand.txt](LICENSES/LicenseRef-vetctl-Brand.txt). Forks must use their own name and logo.
The logo lettering uses [Azeret Mono](https://github.com/displaay/Azeret) (SIL Open Font License 1.1), converted to paths.
GeoIP data from [DB-IP](https://db-ip.com) is licensed under [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/).

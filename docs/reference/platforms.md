<!--
SPDX-FileCopyrightText: 2026 Arne K.
SPDX-License-Identifier: CC-BY-NC-4.0
-->

# Supported platforms

## Distributions

| Distribution | Package manager | Vulnerability data | Integrity check |
|--------------|-----------------|--------------------|-----------------|
| Debian, Ubuntu and derivatives | dpkg | OSV.dev (Debian Security Tracker, Ubuntu USN) | `dpkg --verify` |
| RHEL, Rocky, AlmaLinux, Fedora, Oracle Linux | rpm | OSV.dev (Red Hat CSAF advisories) | `rpm -Va` |
| Alpine | apk | OSV.dev (Alpine secdb) | `apk audit` |
| Arch and derivatives | pacman | security.archlinux.org | `pacman -Qkk` |

Other distributions run every module that does not depend on the package
manager.

## Architectures

`amd64`, `arm64` and `armv7`. The binary is static (`CGO_ENABLED=0`) and has
no runtime dependencies.

## Init systems

| Init | Scheduled scans | Watcher |
|------|-----------------|---------|
| systemd | timer | service |
| OpenRC (Alpine) | cron | init script |
| other | cron | run `vetctl watch` under your supervisor |

## Optional tools

vetctl uses these when installed and skips the related checks otherwise:

| Tool | Used for |
|------|----------|
| `smartctl` (smartmontools 7+) | S.M.A.R.T. |
| `zpool`, `btrfs`, `mdadm` | storage health |
| `docker` socket | Docker, nginx and NPM in containers |
| `nginx`, `apachectl` | web server configuration on the host |
| `restic`, `borg` | backup freshness |
| `journalctl` | logins from journald |
| `ufw`, `firewall-cmd`, `nft`, `iptables` | firewall state |
| `minisign` | signature check in the install script |

Not supported: Windows, macOS and BSD.

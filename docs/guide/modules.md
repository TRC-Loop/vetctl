<!--
SPDX-FileCopyrightText: 2026 Arne K.
SPDX-License-Identifier: CC-BY-NC-4.0
-->

# Modules

A scan runs these modules in order. Run only some with
`vetctl scan --module config,disk`, or disable modules permanently with
`general.disable_modules`.

| Module | Area |
|--------|------|
| [`vulns`](#vulns) | Vulnerable packages, app dependencies, end of life |
| [`config`](#config) | Configuration and hardening |
| [`apps`](#apps) | Docker, nginx, Apache, Nginx Proxy Manager |
| [`surface`](#surface) | Open ports, firewall bypass, TLS |
| [`logins`](#logins) | Login activity since the last scan |
| [`secrets`](#secrets) | Exposed secrets and access keys |
| [`trust`](#trust) | Package integrity and provenance |
| [`activity`](#activity) | Drift and suspicious behaviour |
| [`disk`](#disk) | Disk and storage health |
| [`ops`](#ops) | Backups, reboots, stale libraries |

## vulns

- Package inventory from dpkg, rpm, apk and pacman.
- Distro-aware matching: Debian, Ubuntu, RHEL family and Alpine through the
  distro ecosystems in [OSV.dev](https://osv.dev), Arch through
  [security.archlinux.org](https://security.archlinux.org). No NVD version
  matching: distros backport fixes, so NVD version ranges cause false positives.
- Application dependencies from `go.sum`, `package-lock.json`,
  `requirements.txt` and `Cargo.lock` inside the [filesystem scope](scope.md).
- End of life for the OS and runtimes (Python, Node.js, PHP, Go, Ruby, Java)
  from [endoflife.date](https://endoflife.date).
- Packages inside Docker images with `--docker-deep`.
- Findings are grouped per package and ranked as described in
  [Prioritisation](prioritisation.md).

## config

- `sshd -T`: root login, password and empty password auth, weak ciphers, MACs
  and key exchange, and more.
- sysctl network and kernel hardening.
- AppArmor or SELinux actually enforcing.
- Firewall active (ufw, firewalld, nftables, iptables).
- sudoers `NOPASSWD`, accounts with empty passwords, extra UID 0 accounts,
  unused accounts.
- Automatic security updates, NTP synchronisation.
- Permissions on sensitive paths.

Most simple checks are [TOML rules](rules.md) you can extend.

## apps

In-depth checks for Docker, nginx, Apache and Nginx Proxy Manager, on the host
and inside containers. See [Docker, nginx, Apache, NPM](apps.md).

## surface

- Listening sockets on all interfaces or public addresses, with the owning
  process. Ports in `surface.allowed_public_ports` are fine; databases and
  admin ports rank higher.
- Docker publishing ports while ufw or firewalld is active: Docker writes its
  own iptables rules, so published ports bypass the host firewall.
- TLS on local listeners and certificate files: expiry, self-signed
  certificates on public ports, TLS 1.0 and 1.1.

## logins

- Reads journald, `auth.log` or `secure`, and `wtmp`, starting where the last
  scan stopped.
- Bursts of failed logins per IP, root logins, logins from new IPs, new
  countries (with [GeoIP](notifications.md#geoip)), logins at odd hours.
- vetctl does not ban anyone. Findings suggest the matching CrowdSec or
  fail2ban command instead.

## secrets

- World-readable `.env` files, private keys and credential files.
- SSH private keys without a passphrase.
- Tokens and passwords in shell and REPL history files (shown masked).
- `authorized_keys` inventory, weak key types and sizes.

## trust

- Package integrity: `dpkg --verify`, `rpm -Va`, `pacman -Qkk`, `apk audit`.
- Third-party repositories, PPAs and AUR packages.
- Binaries in system directories that no package installed.

## activity

- [Drift](drift.md): new listening ports, users, SUID binaries, cron jobs,
  systemd units and `authorized_keys` entries.
- Processes running from `/tmp`, `/var/tmp`, `/dev/shm` or from deleted files.
- Canary files that were read, changed or deleted.
- Established connections to IPs on public blocklists.
- Crypto miners by name, command line, pool ports and sustained CPU.

## disk

- S.M.A.R.T. via `smartctl -j` for HDDs (attributes 5, 187, 188, 197, 198)
  and NVMe (percentage used, available spare, media errors, critical warning),
  with history so growing counters alert.
- RAID controllers and USB bridges via `[[disk.devices]]` (`-d megaraid,N`,
  `-d sat`).
- Virtual machines are detected and S.M.A.R.T. is skipped quietly.
- mdadm, ZFS and btrfs health and errors.
- Filesystem and inode fill levels.

## ops

- Backup freshness for restic and borg repositories.
- Pending reboot or newer installed kernel.
- Services still running with deleted (updated) libraries, with the restart
  command.

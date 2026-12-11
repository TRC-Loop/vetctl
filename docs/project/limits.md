<!--
SPDX-FileCopyrightText: 2026 Arne K.
SPDX-License-Identifier: CC-BY-NC-4.0
-->

# Known limits

- **A compromised root can lie.** If an attacker has root, they can make the
  agent report "all clean". vetctl is a health check, not a tamper-proof
  sensor. Notifications and Prometheus metrics leaving the host help: a scan
  that suddenly stops reporting is a signal too.
- **S.M.A.R.T. does not reliably predict failures.** Many disks fail without
  warning. vetctl reports what the drive tells it, and keeps history so growing
  error counters stand out. Keep backups.
- **Not a SIEM.** Linux only. No Windows or macOS agents, no compliance
  mapping, no active response: vetctl never blocks, kills or changes anything.
- **Vulnerability data is only as good as the feeds.** Distros sometimes
  publish advisories late, and packages from outside the distro (manually
  installed binaries, vendored libraries) may not be matched.
- **Containers.** Package vulnerabilities inside images need `--docker-deep`.
  RPM-based images are not inventoried yet (their package database is SQLite).

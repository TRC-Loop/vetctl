---
title: vetctl
hide:
  - navigation
  - toc
---

<!--
SPDX-FileCopyrightText: 2026 Arne K.
SPDX-License-Identifier: EUPL-1.2
-->

<div class="vx-hero" markdown>

![vetctl](assets/vetctl-lockup-dark.svg#only-light)
![vetctl](assets/vetctl-lockup-light.svg#only-dark)

<p class="vx-tagline">Lightweight, self-hosted Linux server health and security agent. One static binary that checks vulnerabilities, configuration, web servers, containers, logins, secrets, disks and suspicious activity, and never changes your system.</p>

[Get started](getting-started/install.md){ .md-button .md-button--primary }
[CLI reference](cli/index.md){ .md-button }

</div>

!!! warning "Early development"

    vetctl is pre-alpha. These docs describe the design and what is implemented
    so far. Nothing is released yet, and the CLI, config and report format may
    still change before the first tagged version.

## What you get

<div class="grid cards" markdown>

-   :lucide-package-search: **Vulnerabilities that matter**

    ---

    Distro-aware package matching with OSV.dev and distro trackers, ranked by
    CISA KEV, EPSS and whether the package actually runs and listens.

    [:octicons-arrow-right-24: Prioritisation](guide/prioritisation.md)

-   :lucide-server-cog: **Your stack, in depth**

    ---

    Dedicated checks for Docker, nginx, Apache and Nginx Proxy Manager, on the
    host and inside containers.

    [:octicons-arrow-right-24: Docker, nginx, Apache, NPM](guide/apps.md)

-   :lucide-shield-check: **Hardening**

    ---

    SSH, sysctl, MAC, firewall, sudo, accounts, updates, time sync and file
    permissions, with a fix command or config diff for every finding.

    [:octicons-arrow-right-24: Modules](guide/modules.md)

-   :lucide-activity: **Drift and activity**

    ---

    New ports, users, SUID binaries, cron jobs, units and keys since the last
    scan, plus canaries, blocklisted connections and miners.

    [:octicons-arrow-right-24: Drift](guide/drift.md)

-   :lucide-hard-drive: **Disks and backups**

    ---

    S.M.A.R.T. with trends, RAID, ZFS and btrfs, fill levels, and whether your
    restic or borg backups are fresh.

    [:octicons-arrow-right-24: Modules](guide/modules.md#disk)

-   :lucide-bell-ring: **Alerts on change**

    ---

    ntfy, email, Matrix and Pushover, only for new findings, deduplicated.
    Prometheus textfile metrics included.

    [:octicons-arrow-right-24: Notifications](guide/notifications.md)

</div>

## At a glance

<div class="vx-terminal" markdown>

```console
$ sudo vetctl scan
[17:28:04] INFO     vulns    OSV feed loaded (cached, 2h old)
===> [17:28:05] HIGH     vulns    openssl 3.0.13: CVE-2024-XXXX (KEV, listening on 0.0.0.0:443)
===> [17:28:05] HIGH     config   sshd: PasswordAuthentication yes
[17:28:06] OK       disk     /dev/sda healthy
[4/10] surface  70 / 84 [###############.....] 83.33% 2s ETA 0s

Findings
  apps     MEDIUM   nginx: server_tokens on (version disclosed)
  config   HIGH     sshd: PasswordAuthentication yes
  surface  CRITICAL docker: port 5432 published, bypasses ufw
  vulns    HIGH     openssl 3.0.13: CVE-2024-XXXX (KEV, listening on 0.0.0.0:443)

1 critical, 2 high, 1 medium, 0 low (79 passed)
2 new, 1 resolved since last scan
```

</div>

## Principles

- **Read-only.** vetctl reports and suggests. It never changes the system on its own.
- **Least privilege.** Scans run as root, then drop to an unprivileged user to write reports and send notifications.
- **Free, open data.** No accounts or license keys are needed for the defaults.
- **Honest about the network.** Every outbound request is documented in [Feeds and network use](guide/feeds.md), and `--offline` works from cache.
- **Scriptable.** `--json` on every command, a [versioned report schema](reference/report-schema.md) and [documented exit codes](reference/exit-codes.md).

<!--
SPDX-FileCopyrightText: 2026 Arne K.
SPDX-License-Identifier: CC-BY-NC-4.0
-->

# Status and roadmap

vetctl is in **early development**: 0.x releases are out, and the CLI, config
and report format may still change between them. See the
[releases](https://github.com/TRC-Loop/vetctl/releases) for what changed.

| Area | State |
|------|-------|
| Core: config, report schema, scan engine, terminal output, CLI | released |
| Modules: vulns, config, apps, surface, logins, secrets, trust, activity, disk, ops | released, being refined |
| Docker, nginx, Apache and Nginx Proxy Manager checks | released, being refined |
| Watcher, notifications, Prometheus | released, little tested |
| Versions export (JSON, CSV, CycloneDX, SPDX) | released |
| Self-update with minisign | released |
| Install script, systemd and OpenRC units, packages | released |
| Signed releases | released |
| ComplianceAsCode based rules | planned |
| Web panel collecting results from many agents | maybe later |

The agent will always stay fully usable without a panel.

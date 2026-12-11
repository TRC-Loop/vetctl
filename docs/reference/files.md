<!--
SPDX-FileCopyrightText: 2026 Arne K.
SPDX-License-Identifier: CC-BY-NC-4.0
-->

# Files and directories

vetctl writes only to its own directories. Removing the binary and these paths
removes it completely.

| Path | Contents | Written by |
|------|----------|------------|
| `/usr/local/bin/vetctl` (or `/usr/bin/vetctl` from packages) | the binary | installer, `vetctl update` |
| `/etc/vetctl/config.toml` | configuration (optional) | you |
| `/etc/vetctl/rules.d/*.toml` | your own [rules](../guide/rules.md) | you |
| `/var/lib/vetctl/scans/*.json` | one [report](report-schema.md) per scan | `vetctl scan` |
| `/var/lib/vetctl/accepted.json` | accepted risks | `vetctl accept` |
| `/var/lib/vetctl/canaries.json` | canary baseline | `vetctl canary create` |
| `/var/cache/vetctl/` | feeds, GeoIP database, registry and package index caches | `vetctl scan`, `vetctl feeds`, `vetctl versions` |
| `<prometheus.textfile_dir>/vetctl.prom` | metrics, only when enabled | `vetctl scan` |
| canary files | decoys at the configured paths | `vetctl canary create` only |
| systemd units, cron file | scheduling | installer or package |

Report, state and cache paths are configurable in `[general]`. Report files are
created with mode `0640` and directories with `0750`, owned by the `vetctl`
user that scans drop to.

## Uninstall

```sh
sudo sh install.sh --uninstall
```

or by hand:

```sh
sudo systemctl disable --now vetctl-scan.timer vetctl-watch.service vetctl-feeds.timer
sudo rm -f /usr/local/bin/vetctl /etc/systemd/system/vetctl-* /etc/cron.d/vetctl
sudo rm -rf /etc/vetctl /var/lib/vetctl /var/cache/vetctl
sudo userdel vetctl
```

Canary files you created live at the paths you configured; `vetctl canary list`
shows them before you remove vetctl.

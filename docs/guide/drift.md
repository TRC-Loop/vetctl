<!--
SPDX-FileCopyrightText: 2026 Arne K.
SPDX-License-Identifier: CC-BY-NC-4.0
-->

# Drift

Each full scan stores a baseline in its report. The next scan compares against
it and reports what appeared:

| New since the last scan | Severity |
|-------------------------|----------|
| account with UID 0 | critical |
| SUID or SGID binary | high |
| `authorized_keys` entry | high |
| user account | medium |
| cron job | medium |
| systemd unit | medium |
| listening port | via the [`surface`](modules.md#surface) module |

The first scan only learns the baseline.

## vetctl diff

`vetctl diff` compares the last two full scans: new and resolved findings,
and items added to or removed from every tracked list.

```console
$ vetctl diff
Comparing 2026-12-10T04-17-02 with 2026-12-11T04-17-09
+ 7d2e1a activity HIGH     new SUID binary /usr/local/bin/helper
- 3c4d5e vulns    HIGH     curl 8.5.0: CVE-2024-YYYY
+ activity.suid            path=/usr/local/bin/helper mode=-rwsr-xr-x
+ surface.ports            tcp/8080 node
```

Compare any two scans with `--from` and `--to` (IDs from `vetctl history`).

## Real time

Drift in SUID binaries, `authorized_keys` and cron can also be caught as it
happens by the [watcher](watcher.md).

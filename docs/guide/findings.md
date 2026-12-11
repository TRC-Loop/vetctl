<!--
SPDX-FileCopyrightText: 2026 Arne K.
SPDX-License-Identifier: CC-BY-NC-4.0
-->

# Findings, fixes and accepted risks

## Severities

| Severity | Meaning |
|----------|---------|
| `critical` | act now: actively exploited and exposed, compromise indicators, failing disks |
| `high` | fix soon: exploitable weakness or exposure |
| `medium` | should fix: hardening gap, likely misconfiguration |
| `low` | good to know: minor or informational |

Passed checks have no severity. Show them with `--all-findings`.

## IDs

Each finding has a short ID like `a3f9c1`, derived from the module, the check
and the subject (for example the package name or the device). The same problem
keeps the same ID from scan to scan, which is what makes change detection,
deduplicated notifications and accepted risks work. Any unique prefix of three
or more characters works too: `vetctl show a3f`.

## Fixes

Every finding carries a fix: a command, a config diff, or a note when there is
no single command. vetctl never runs fixes itself.

```sh
vetctl show a3f9c1        # always shows the fix
sudo vetctl scan --fix    # inline under every finding
```

## Accepting a risk

Some findings are fine for your setup. Accept them with a reason:

```sh
vetctl accept a3f9c1 --reason "only reachable via VPN"
vetctl accept a3f9c1 --reason "vendor fix pending" --expires 30d
vetctl accept a3f9c1 --reason "legacy host" --expires 2027-06-01
```

Accepted findings:

- stay in reports, marked with the reason
- do not count in the summary, the exit code or notifications
- come back automatically when the acceptance expires

List and withdraw acceptances:

```sh
vetctl accepted
vetctl unaccept a3f9c1
```

By default an expiry is optional. Require one, or set a default:

```toml
[accept]
require_expiry = true
default_expiry = "90d"
```

Acceptances are stored in `/var/lib/vetctl/accepted.json`, with who accepted
(the `SUDO_USER` when run through sudo) and when.

## Changes since the last scan

Every report records which finding IDs are new and which were resolved
compared with the previous full scan. `vetctl diff` shows them together with
[drift](drift.md) in tracked state.

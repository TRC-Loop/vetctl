<!--
SPDX-FileCopyrightText: 2026 Arne K.
SPDX-License-Identifier: CC-BY-NC-4.0
-->

# Report schema

Every scan writes one JSON report to `/var/lib/vetctl/scans/<id>.json`
(`vetctl report --json` prints it, `vetctl scan --json` prints the new one).
The last 365 full scans are kept (`general.keep_scans`).

The `schema` field is the format version, currently **1**. New fields may be
added at any time without changing it. Removing, renaming or retyping a field
means a new schema version.

## Top level

| Field | Type | Description |
|-------|------|-------------|
| `schema` | int | always `1` for this format |
| `id` | string | scan ID, the start time as `2006-01-02T15-04-05` |
| `vetctl_version` | string | version that wrote the report |
| `host` | object | [host](#host) |
| `started_at`, `finished_at` | string | RFC 3339 timestamps |
| `duration_ms` | int | scan duration |
| `options` | object | `docker_deep`, `fs_deep`, `offline`, `modules`, `targets` |
| `partial` | bool | true when limited by `--module` or software targets |
| `modules` | array | per module: `name`, `checks`, `passed`, `findings`, `duration_ms`, `skipped` |
| `findings` | array | [findings](#finding), sorted by module then severity |
| `passed` | array | passed checks: `module`, `check`, `title` |
| `summary` | object | `critical`, `high`, `medium`, `low`, `passed`, `accepted` (accepted findings are not counted per severity) |
| `changes` | object | `previous` (scan ID), `new` and `resolved` (finding IDs) |
| `errors` | array | checks that could not run: `module`, `message` |
| `state` | object | per module baselines for drift and history (keys like `activity.suid`); internal, may change |

## Host

| Field | Description |
|-------|-------------|
| `hostname` | host name |
| `os` | `id`, `id_like`, `name`, `pretty_name`, `version_id`, `version_codename`, `family` (`debian`, `rhel`, `alpine`, `arch`, `unknown`) |
| `kernel` | running kernel release |
| `arch` | `amd64`, `arm64`, `arm` |
| `virtualization` | `none` or the hypervisor/container type |
| `systemd` | whether systemd is running |

## Finding

| Field | Type | Description |
|-------|------|-------------|
| `id` | string | 6 hex characters, stable across scans |
| `module` | string | module name |
| `check` | string | check identifier, e.g. `sshd.password_authentication` |
| `subject` | string | what the finding is about: package, path, port, device |
| `severity` | string | `low`, `medium`, `high`, `critical` |
| `title` | string | one line |
| `detail` | string | explanation |
| `fix` | object | `commands` (array), `diff` (unified diff), `note` |
| `references` | array | URLs |
| `tags` | array | e.g. `kev`, `epss`, `listening` |
| `evidence` | object | check specific data |
| `accepted` | object | present when accepted: `reason`, `by`, `created`, `expires` |

## Example

```json
{
  "schema": 1,
  "id": "2026-12-11T17-44-04",
  "vetctl_version": "0.1.0",
  "partial": false,
  "summary": { "critical": 1, "high": 2, "medium": 1, "low": 1, "passed": 79, "accepted": 0 },
  "changes": { "previous": "2026-12-10T17-44-01", "new": ["b41c09", "a1b2c3"], "resolved": ["3c4d5e"] },
  "findings": [
    {
      "id": "a1b2c3",
      "module": "config",
      "check": "sshd.password_authentication",
      "severity": "high",
      "title": "sshd: PasswordAuthentication yes",
      "fix": { "commands": ["sudo systemctl reload ssh"], "diff": "-PasswordAuthentication yes\n+PasswordAuthentication no\n" }
    }
  ]
}
```

## Using it

```sh
vetctl report --json | jq '.summary'
vetctl status --json | jq -r '.[] | select(.severity == "critical") | .title'
```

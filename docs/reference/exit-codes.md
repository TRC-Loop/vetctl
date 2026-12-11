<!--
SPDX-FileCopyrightText: 2026 Arne K.
SPDX-License-Identifier: CC-BY-NC-4.0
-->

# Exit codes

Exit codes are part of vetctl's interface and only change with a major version.

## Default: `severity`

| Code | Meaning |
|------|---------|
| `0` | success; for `scan`: no open findings |
| `1` | scan found low or medium findings (highest open severity) |
| `2` | scan found high findings |
| `3` | scan found critical findings |
| `4` | runtime error (feed unreachable with no cache, unreadable file, ...) |
| `5` | invalid usage: unknown command or flag, bad argument, missing input without a terminal |
| `6` | permission denied (for example saving a report as a non-root user) |
| `7` | not found: no scans yet, unknown finding ID or scan |
| `130` | interrupted with Ctrl-C (SIGINT) |
| `143` | terminated (SIGTERM) |

Accepted findings do not count.

## Alternatives

Pick another scheme in the config:

```toml
[general]
exit_codes = "findings"   # severity, findings or errors
```

| Mode | Codes |
|------|-------|
| `findings` | `0` no open findings, `1` open findings, `2` any error |
| `errors` | `0` unless something failed; errors use `4` to `7` as above |

## Errors

Errors are printed on stderr: one line saying what failed, then the command
that fixes it.

```console
$ vetctl status
Error: no scans found in /var/lib/vetctl/scans
Run: sudo vetctl scan
```

With `--json`, stdout stays empty and stderr gets a JSON object:

```json
{"error":{"code":"NO_SCANS","exit_code":7,"message":"no scans found in /var/lib/vetctl/scans","retryable":false,"run":"sudo vetctl scan"}}
```

If vetctl itself crashes, it says so, prints the version, platform and command,
and asks you to [report the bug](https://github.com/TRC-Loop/vetctl/issues/new).

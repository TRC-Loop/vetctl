<!--
SPDX-FileCopyrightText: 2026 Arne K.
SPDX-License-Identifier: CC-BY-NC-4.0
-->

# Notifications

vetctl notifies only about **changes**: findings at or above the threshold that
are new since the last full scan. A finding that stays open is not sent again.
Accepted findings are never sent.

## Channels

Configure any number of each:

=== "ntfy"

    ```toml
    [[notify.ntfy]]
    url   = "https://ntfy.sh"
    topic = "my-servers-8f3k"
    token = "env:NTFY_TOKEN"
    ```

=== "Email"

    ```toml
    [[notify.email]]
    host     = "smtp.example.com"
    port     = 587
    tls      = "starttls"   # starttls, tls or none
    username = "vetctl@example.com"
    password = "file:/etc/vetctl/smtp-password"
    from     = "vetctl@example.com"
    to       = ["ops@example.com"]
    ```

=== "Matrix"

    ```toml
    [[notify.matrix]]
    homeserver   = "https://matrix.example.org"
    access_token = "env:MATRIX_TOKEN"
    room_id      = "!abcdef:example.org"
    ```

=== "Pushover"

    ```toml
    [[notify.pushover]]
    token = "env:PUSHOVER_TOKEN"
    user  = "env:PUSHOVER_USER"
    ```

### Secrets

Secret values can be written inline, or referenced so they stay out of the
config file:

- `env:NAME` reads the environment variable `NAME`
- `file:/path` reads the first line of a file

## What is sent

```toml
[notify]
threshold   = "high"       # low, medium, high, critical
grouping    = "scan"       # one message per scan, or "finding" for one each
content     = ["hostname", "counts", "changes", "top"]
top_others  = 10           # all criticals plus this many others
on_failure  = true         # tell me when a scan fails
on_resolved = false        # also report resolved findings
```

A scan message looks like this:

```text
vetctl: 2 new findings on web-1

Host: web-1 (Debian GNU/Linux 12 (bookworm))
Open: 1 critical, 2 high, 1 medium, 1 low (79 passed)
Changes: 2 new, 1 resolved since last scan
New findings:
  CRITICAL surface docker: port 5432 published, bypasses ufw (b41c09)
  HIGH config sshd: PasswordAuthentication yes (a1b2c3)

Details: vetctl show <id>
```

## Scan failures

When a scan crashes or cannot finish, vetctl sends a failure notice (on by
default, `notify.on_failure`).

## Prometheus

Write metrics for the node_exporter textfile collector after every scan:

```toml
[prometheus]
enabled      = true
textfile_dir = "/var/lib/prometheus/node-exporter"
```

Metrics include `vetctl_findings{severity="..."}`, `vetctl_findings_new`,
`vetctl_findings_resolved`, `vetctl_checks_passed`,
`vetctl_scan_duration_seconds`, `vetctl_scan_timestamp_seconds` and
`vetctl_module_findings{module="..."}`.

## GeoIP

The [`logins`](modules.md#logins) module can flag logins from new countries.
Pick a provider:

| Provider | Needs | Notes |
|----------|-------|-------|
| `dbip` | nothing | DB-IP Lite, monthly, [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/) (attribution required) |
| `maxmind` | account ID and license key | GeoLite2 Country |
| `ipinfo` | token | IPinfo Lite |

```toml
[logins.geoip]
provider = "dbip"

[logins]
allowed_countries = ["DE", "AT", "CH"]
```

<!--
SPDX-FileCopyrightText: 2026 Arne K.
SPDX-License-Identifier: CC-BY-NC-4.0
-->

# First scan

vetctl works without a config file. Run a scan as root:

```sh
sudo vetctl scan
```

At a terminal you see a live log and a progress bar on stderr. Findings are
prefixed with `===>`. When the scan finishes, the findings list and a summary
are printed on stdout:

```console
Findings
  a1b2c3 config   HIGH     sshd: PasswordAuthentication yes
  9f8e7d surface  MEDIUM   redis listening on 0.0.0.0:6379

0 critical, 1 high, 1 medium, 0 low (61 passed)
First scan: no previous scan to compare with
Done in 41.2s
Report saved to /var/lib/vetctl/scans/2026-12-11T17-44-04.json
```

!!! tip "Not root?"

    vetctl also runs as a normal user, but many checks need root (reading
    `/etc/shadow`, other users' files, `smartctl`, process details) and will be
    incomplete. vetctl tells you when that happens.

## Look at a finding

Every finding has a short ID. Show the details and the fix:

```sh
vetctl show a1b2c3
```

```console
HIGH sshd: PasswordAuthentication yes
  ID       a1b2c3
  Module   config
  Check    sshd.password_authentication

  Password logins can be brute forced. Use keys instead.

Fix
  --- /etc/ssh/sshd_config
  +++ /etc/ssh/sshd_config
  -PasswordAuthentication yes
  +PasswordAuthentication no
  $ sudo systemctl reload ssh
```

Add `--fix` to `vetctl scan` to print fixes inline under every finding.

## Accept a risk

If a finding is fine for your setup, accept it with a reason. It stays in the
reports, but no longer counts for the summary, exit code or notifications:

```sh
vetctl accept 9f8e7d --reason "redis is firewalled, only reachable via wg0" --expires 90d
```

See [Findings, fixes and accepted risks](../guide/findings.md).

## Scan only what you care about

```sh
sudo vetctl scan nginx
sudo vetctl scan docker npm
```

See [Scanning specific software](../guide/targeted-scans.md).

## Next

- [Schedule daily scans](scheduling.md)
- [Set up notifications](../guide/notifications.md)

<!--
SPDX-FileCopyrightText: 2026 Arne K.
SPDX-License-Identifier: CC-BY-NC-4.0
-->

# Custom rules

Complex checks are Go code compiled into vetctl. Simple ones are TOML rules:
vetctl ships its own set, and you can add yours in `/etc/vetctl/rules.d/*.toml`.

## Example

```toml title="/etc/vetctl/rules.d/company.toml"
[[rule]]
id          = "company.sshd.allow_groups"
module      = "config"
title       = "sshd: AllowGroups is not set"
severity    = "medium"
description = "Only members of the ssh-users group should be able to log in."
fix         = ["echo 'AllowGroups ssh-users' | sudo tee /etc/ssh/sshd_config.d/50-groups.conf", "sudo systemctl reload ssh"]
references  = ["https://man.openbsd.org/sshd_config#AllowGroups"]

[rule.sshd]
key    = "allowgroups"
expect = ["ssh-users"]

[[rule]]
id       = "company.sysctl.ip_forward"
module   = "config"
title    = "IP forwarding is enabled"
severity = "low"
families = ["debian", "rhel"]

[rule.sysctl]
key    = "net.ipv4.ip_forward"
expect = ["0"]
```

## Fields

| Field | Required | Meaning |
|-------|----------|---------|
| `id` | yes | unique ID; also used in `rules.disabled` |
| `module` | yes | module that runs it (`config`, `secrets`, `trust`, ...) |
| `title` | yes | shown in the findings list |
| `severity` | yes | `low`, `medium`, `high` or `critical` |
| `description` | no | shown by `vetctl show` |
| `fix`, `fix_diff` | no | fix commands or a config diff |
| `references` | no | links |
| `families` | no | only on `debian`, `rhel`, `alpine` or `arch` hosts |

## Check types

Each rule has exactly one check:

| Check | Fields | Passes when |
|-------|--------|-------------|
| `file_mode` | `path`, `max_mode`, `owner`, `group` | the file is no more permissive than `max_mode` and owned as given |
| `file_contains` | `path` (or glob), `regex`, `must_match` | the regex matches (or does not, with `must_match = false`) |
| `sysctl` | `key`, `expect` or `min`/`max` | the value is allowed |
| `sshd` | `key`, `expect` | `sshd -T` reports an allowed value |
| `command` | `cmd`, `args`, `expect_regex`, `expect_exit` | output and exit code match |
| `path_exists`, `path_absent` | `path` | the path exists or does not |

Rules are validated when loaded. Unknown keys are errors, so typos do not
silently disable a check.

## Disabling rules

```toml
[rules]
disabled = ["sysctl.ip_forward"]
```

## Compliance content

vetctl does not ship CIS benchmark content. Rules derived from
[ComplianceAsCode](https://github.com/ComplianceAsCode/content) (BSD-3-Clause)
may be added later in a separate folder under their own license.

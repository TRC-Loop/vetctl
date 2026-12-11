<!--
SPDX-FileCopyrightText: 2026 Arne K.
SPDX-License-Identifier: CC-BY-NC-4.0
-->

# Install

## Install script (recommended)

```sh
curl -fsSL https://raw.githubusercontent.com/TRC-Loop/vetctl/main/packaging/install.sh | sudo sh
```

Prefer to read it first:

```sh
curl -fsSLO https://raw.githubusercontent.com/TRC-Loop/vetctl/main/packaging/install.sh
less install.sh
sudo sh install.sh
```

The script asks a few questions, each answered with Enter for the
capitalised default:

| Question | Default |
|----------|---------|
| Run a daily scan automatically (systemd timer, or cron without systemd)? | Yes |
| Create `/etc/vetctl/config.toml` with every option explained? | Yes |
| minisign is not installed: continue with the checksum only? | **No** |

Install [minisign](https://jedisct1.github.io/minisign/) first
(`apt install minisign`, `apk add minisign`, ...) so the release signature is
checked. Without it, only the SHA-256 checksum from the release can be
checked: that catches a broken download, but not a tampered release, so the
script asks before going on.

Then it shows the plan and asks once more before changing anything:

1. download the static binary for this architecture (`amd64`, `arm64`, `armv7`) and verify it
2. install `/usr/local/bin/vetctl`
3. create the unprivileged system user `vetctl` and the directories from [Files and directories](../reference/files.md)
4. write the config, if you said yes
5. set up the daily scan, if you said yes

Running it again updates vetctl in place and keeps your config. Without a
terminal (cloud-init, Ansible) it uses the defaults, and stops when minisign
is missing unless `--yes` is given.

| Option | Meaning |
|--------|---------|
| `--version X` | install release X instead of the latest |
| `--bin-dir DIR` | install the binary somewhere else |
| `--no-schedule` | skip the daily scan |
| `--no-config` | do not create the config file |
| `-y`, `--yes` | answer yes to every question, including installing without minisign |
| `--uninstall` | remove the binary, timer and cron job |
| `--uninstall --purge` | also remove config, reports, caches and the `vetctl` user |

## Verifying a download by hand

Every release file has a `.minisig` signature made with the vetctl release
key:

```text
RWSzGeZE4a/T5iU9Qk9D8KOw8BzfIG0FixoQ/jm/CAxYbaOaqVVpOMap
```

```sh
minisign -Vm vetctl_linux_amd64 -P RWSzGeZE4a/T5iU9Qk9D8KOw8BzfIG0FixoQ/jm/CAxYbaOaqVVpOMap
```

The same key is built into release binaries, so `vetctl update` checks every
update against it before installing.

## Packages

Every [release](https://github.com/TRC-Loop/vetctl/releases/latest) has
`.deb`, `.rpm` and `.apk` packages for amd64, arm64 and armv7, each with a
`.minisig` signature. They install the binary, the systemd units and
`/etc/vetctl/config.toml`, create the `vetctl` user and enable the daily scan
timer, without asking:

```sh
sudo apt install ./vetctl_*_amd64.deb
```

Update by installing the newer package, so the package manager keeps track
of the installed version.

## Build from source

You need Go (see the version in `go.mod`).

```sh
git clone https://github.com/TRC-Loop/vetctl.git
cd vetctl
CGO_ENABLED=0 go build -o vetctl .
sudo install -m 0755 vetctl /usr/local/bin/vetctl
```

Cross compile for another architecture from any machine:

```sh
GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o vetctl-arm64 .
GOOS=linux GOARCH=arm GOARM=7 CGO_ENABLED=0 go build -o vetctl-armv7 .
```

## go install

```sh
go install github.com/TRC-Loop/vetctl@latest
```

This only installs the binary. Create the user and directories yourself, or run
vetctl as root with `general.user = "root"`.

## Next

[Run your first scan](first-scan.md).

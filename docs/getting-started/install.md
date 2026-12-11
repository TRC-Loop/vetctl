<!--
SPDX-FileCopyrightText: 2026 Arne K.
SPDX-License-Identifier: CC-BY-NC-4.0
-->

# Install

!!! note "Not released yet"

    There is no tagged release yet. Until there is, build from source. The
    install script and packages below describe how releases will ship.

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

## Install script

```sh
curl -fsSLO https://github.com/TRC-Loop/vetctl/releases/latest/download/install.sh
less install.sh        # read it first
sudo sh install.sh
```

The script:

1. detects the architecture (`amd64`, `arm64`, `armv7`)
2. downloads the static binary and verifies its [minisign](https://jedisct1.github.io/minisign/) signature (or, without `minisign` installed, the SHA-256 checksum, with a warning)
3. installs `/usr/local/bin/vetctl`
4. creates the unprivileged system user `vetctl` and the directories from [Files and directories](../reference/files.md)
5. installs a daily **systemd timer**, or a **cron job** when the system has no systemd

It shows this plan and asks before changing anything (`--yes` skips the
question). Running it again updates vetctl in place.

| Option | Meaning |
|--------|---------|
| `--version X` | install release X instead of the latest |
| `--bin-dir DIR` | install the binary somewhere else |
| `--no-schedule` | skip the daily scan |
| `-y`, `--yes` | do not ask before installing |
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

Releases will include `.deb`, `.rpm` and `.apk` packages and an AUR package.
Packages install the binary, the systemd units, an example config and create
the `vetctl` user.

## go install

```sh
go install github.com/TRC-Loop/vetctl@latest
```

This only installs the binary. Create the user and directories yourself, or run
vetctl as root with `general.user = "root"`.

## Next

[Run your first scan](first-scan.md).

<!--
SPDX-FileCopyrightText: 2026 Arne K.
SPDX-License-Identifier: CC-BY-NC-4.0
-->

# Deep scans and filesystem scope

## Deep flags

| Flag | Effect |
|------|--------|
| `--docker-deep` | OS packages and app dependencies inside every local Docker image (vulnerabilities and `vetctl versions`) |
| `--fs-deep` | walk the whole filesystem instead of the high-risk directories |
| `--deep` | all of the above |

Expect a few extra minutes with `--deep`, depending on disk size and the
number of images.

## Filesystem scope

The filesystem walk is shared by several checks: SUID and SGID binaries,
world-readable secrets (`.env`, private keys), world-writable files, shell
histories, lock files for app dependencies and binaries outside the package
manager. The filesystem is walked once per scan.

### Default: high-risk directories

```
/etc  /root  /home
/tmp  /var/tmp  /dev/shm
/usr/local/bin  /usr/local/sbin  /opt  /srv
/var/www  /var/spool/cron
/etc/systemd/system  /usr/lib/systemd/system
```

`node_modules` and `.git` directories are skipped.

### Adding paths

```toml
[filesystem]
paths       = ["/etc", "/root", "/home", "/tmp", "/var/tmp", "/dev/shm", "/usr/local/bin", "/opt", "/srv", "/var/www"]
extra_paths = ["/data/apps"]
paths_file  = "/etc/vetctl/paths.txt"
exclude     = ["/srv/huge-dataset"]
```

`paths` replaces the default list, `extra_paths` adds to it. The paths file
takes one path per line or several separated by `;`. Blank entries and lines
starting with `#` are ignored:

```text title="/etc/vetctl/paths.txt"
/data/apps
/data/uploads;/srv/legacy
/home/deploy
```

### --fs-deep exclusions

With `--fs-deep` the walk starts at `/` and skips:

- virtual filesystems: `/proc`, `/sys`, `/dev`, `/run`
- network and FUSE mounts: `nfs`, `nfs4`, `cifs`, `fuse.*` (by filesystem type)
- Docker layers: `/var/lib/docker/overlay2` (use `--docker-deep` instead)
- btrfs and snapper snapshots: `.snapshots`

```toml
[filesystem.deep]
exclude_paths   = ["/proc", "/sys", "/dev", "/run", "/var/lib/docker/overlay2", "/mnt/backup"]
exclude_fstypes = ["nfs", "nfs4", "cifs", "fuse.sshfs"]
exclude_names   = [".snapshots"]
```

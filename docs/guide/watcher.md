<!--
SPDX-FileCopyrightText: 2026 Arne K.
SPDX-License-Identifier: CC-BY-NC-4.0
-->

# Watcher

The scheduled scan sees the system once a day. The optional watcher is a small,
always-on process for the few things worth knowing immediately:

| Watch | How | Toggle |
|-------|-----|--------|
| Canary files | inotify: opened, read, changed, deleted | `watcher.canaries` |
| Risky logins | follows journald or `auth.log`: root logins, failed bursts | `watcher.logins` |
| Drift | inotify on `authorized_keys`, cron directories and high-risk directories for new SUID files | `watcher.drift` |

Everything else stays in the scheduled scan.

```toml
[watcher]
canaries = true
logins   = true
drift    = true
cooldown = "5m"   # do not repeat the same alert within this time
```

Alerts go to the configured [notification channels](notifications.md) right
away, respecting `notify.threshold`.

## Running it

=== "systemd"

    ```sh
    sudo systemctl enable --now vetctl-watch.service
    journalctl -fu vetctl-watch.service
    ```

=== "OpenRC (Alpine)"

    ```sh
    sudo rc-update add vetctl-watch default
    sudo rc-service vetctl-watch start
    ```

=== "foreground"

    ```sh
    sudo vetctl watch
    ```

## Canary files

Canaries are decoy files nothing legitimate should ever open, such as a fake
credentials file in `/root`. Create the default set once (this is the only
vetctl command that writes outside its own directories, and only when you run
it):

```sh
sudo vetctl canary create
vetctl canary list
```

Add your own paths with `behaviour.canary_paths`. The scheduled scan also
checks canaries for changes, so they are useful even without the watcher.

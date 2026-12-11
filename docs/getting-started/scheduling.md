<!--
SPDX-FileCopyrightText: 2026 Arne K.
SPDX-License-Identifier: CC-BY-NC-4.0
-->

# Scheduling

vetctl is meant to run on a schedule, by default once a day. The install script
picks whatever the system has.

=== "systemd timer"

    ```ini title="/etc/systemd/system/vetctl-scan.timer"
    [Unit]
    Description=Daily vetctl scan

    [Timer]
    OnCalendar=daily
    RandomizedDelaySec=1h
    Persistent=true

    [Install]
    WantedBy=timers.target
    ```

    ```sh
    sudo systemctl enable --now vetctl-scan.timer
    systemctl list-timers vetctl-scan.timer
    journalctl -u vetctl-scan.service
    ```

=== "cron"

    ```cron title="/etc/cron.d/vetctl"
    # m h dom mon dow user command
    17 4 * * * root /usr/local/bin/vetctl scan --quiet
    ```

Without a terminal there is no live log or progress bar: the timer's journal or
cron's mail gets the plain findings list and summary. Notifications are sent
for new findings only.

## Changing the interval

Edit `OnCalendar` (systemd) or the cron schedule. vetctl itself has no
interval setting: the scheduler owns when it runs.

## Feeds on their own schedule

By default feeds are cached for 12 hours and refreshed during a scan when
stale. With `feeds.mode = "schedule"` scans only use the cache and a separate
timer refreshes it:

```sh
sudo systemctl enable --now vetctl-feeds.timer
```

See [Feeds and network use](../guide/feeds.md).

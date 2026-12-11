#!/bin/sh
# SPDX-FileCopyrightText: 2026 Arne K.
# SPDX-License-Identifier: EUPL-1.2
#
# Package pre-remove: stop timers and the watcher. Reports, config and the
# vetctl user are kept; remove /etc/vetctl, /var/lib/vetctl and
# /var/cache/vetctl yourself to delete everything.

if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
	systemctl disable --now vetctl-scan.timer vetctl-feeds.timer vetctl-watch.service >/dev/null 2>&1 || true
fi
if command -v rc-service >/dev/null 2>&1; then
	rc-service vetctl-watch stop >/dev/null 2>&1 || true
	rc-update del vetctl-watch >/dev/null 2>&1 || true
fi
exit 0

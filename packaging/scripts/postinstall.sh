#!/bin/sh
# SPDX-FileCopyrightText: 2026 Arne K.
# SPDX-License-Identifier: EUPL-1.2
#
# Package post-install: create the vetctl user and its directories, and
# enable the daily scan timer on systemd. Runs for .deb, .rpm and .apk.

set -e

if ! id vetctl >/dev/null 2>&1; then
	nologin="$(command -v nologin || echo /sbin/nologin)"
	if command -v useradd >/dev/null 2>&1; then
		useradd --system --no-create-home --home-dir /var/lib/vetctl --shell "$nologin" vetctl
	else
		addgroup -S vetctl 2>/dev/null || true
		adduser -S -D -H -h /var/lib/vetctl -s "$nologin" -G vetctl vetctl
	fi
fi

install -d -m 0755 /etc/vetctl /etc/vetctl/rules.d
install -d -m 0750 -o vetctl -g vetctl /var/lib/vetctl /var/lib/vetctl/scans /var/cache/vetctl

if [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; then
	systemctl daemon-reload >/dev/null 2>&1 || true
	systemctl enable --now vetctl-scan.timer >/dev/null 2>&1 || true
fi
exit 0

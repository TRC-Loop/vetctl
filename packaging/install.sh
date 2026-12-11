#!/bin/sh
# SPDX-FileCopyrightText: 2026 Arne K.
# SPDX-License-Identifier: EUPL-1.2
#
# vetctl installer.
#
# Downloads the static vetctl binary for this machine from GitHub releases,
# verifies it, installs it and sets up a daily scan (systemd timer, or cron
# when systemd is not available).
#
# What it writes:
#   /usr/local/bin/vetctl                      the binary (see --bin-dir)
#   /etc/systemd/system/vetctl-scan.{service,timer}   with systemd
#   /etc/cron.d/vetctl or /etc/periodic/daily/vetctl  without systemd
#   /etc/vetctl/                               config directory (empty)
#   /var/lib/vetctl/, /var/cache/vetctl/       reports, state and caches
#   system user "vetctl"                       used after the scan drops root
#
# Usage:
#   sh install.sh                    install the latest release
#   sh install.sh --version 0.2.0    install a specific release
#   sh install.sh --uninstall        remove binary, timer and cron job
#   sh install.sh --uninstall --purge   also remove config, reports and the user
#
# Verification: when minisign is installed the binary's signature is checked
# against the release key (VETCTL_PUBKEY). Otherwise the SHA-256 checksum
# from the release is checked, which only protects against corrupted
# downloads, and a warning is printed.

set -eu

REPO="TRC-Loop/vetctl"
# Release signing key (minisign). Overridable with VETCTL_PUBKEY.
PUBKEY="${VETCTL_PUBKEY:-}"
VERSION=""
BIN_DIR="/usr/local/bin"
UNINSTALL=0
PURGE=0
NO_SCHEDULE=0

say() { printf '%s\n' "$*" >&2; }
die() { printf 'Error: %s\n' "$*" >&2; exit 1; }

usage() {
	cat >&2 <<'EOF'
vetctl installer

Usage: install.sh [options]

Options:
  --version X      install release X (default: latest)
  --bin-dir DIR    install the binary into DIR (default: /usr/local/bin)
  --no-schedule    do not set up the daily scan (timer or cron)
  --uninstall      remove the binary, timer units and cron job
  --purge          with --uninstall: also remove /etc/vetctl, /var/lib/vetctl,
                   /var/cache/vetctl and the vetctl user
  -h, --help       show this help

Examples:
  sh install.sh
  sh install.sh --version 0.2.0 --no-schedule
  VETCTL_PUBKEY=RWQ... sh install.sh
EOF
}

while [ $# -gt 0 ]; do
	case "$1" in
	--version) [ $# -ge 2 ] || die "--version needs a value"; VERSION="${2#v}"; shift 2 ;;
	--version=*) VERSION="${1#--version=}"; VERSION="${VERSION#v}"; shift ;;
	--bin-dir) [ $# -ge 2 ] || die "--bin-dir needs a value"; BIN_DIR="$2"; shift 2 ;;
	--bin-dir=*) BIN_DIR="${1#--bin-dir=}"; shift ;;
	--no-schedule) NO_SCHEDULE=1; shift ;;
	--uninstall) UNINSTALL=1; shift ;;
	--purge) PURGE=1; shift ;;
	-h | --help) usage; exit 0 ;;
	*) usage; die "unknown option: $1" ;;
	esac
done

[ "$(id -u)" -eq 0 ] || die "run as root (sudo sh install.sh)"
[ "$(uname -s)" = "Linux" ] || die "vetctl supports Linux only"

has() { command -v "$1" >/dev/null 2>&1; }

uninstall() {
	if has systemctl && [ -d /run/systemd/system ]; then
		systemctl disable --now vetctl-scan.timer vetctl-feeds.timer vetctl-watch.service >/dev/null 2>&1 || true
	fi
	for f in /etc/systemd/system/vetctl-scan.service /etc/systemd/system/vetctl-scan.timer \
		/etc/systemd/system/vetctl-feeds.service /etc/systemd/system/vetctl-feeds.timer \
		/etc/systemd/system/vetctl-watch.service /etc/cron.d/vetctl /etc/periodic/daily/vetctl \
		"$BIN_DIR/vetctl" "$BIN_DIR/vetctl.old"; do
		if [ -e "$f" ]; then
			rm -f "$f"
			say "removed $f"
		fi
	done
	if has systemctl && [ -d /run/systemd/system ]; then
		systemctl daemon-reload || true
	fi
	if [ "$PURGE" -eq 1 ]; then
		for d in /etc/vetctl /var/lib/vetctl /var/cache/vetctl; do
			if [ -e "$d" ]; then
				rm -rf "$d"
				say "removed $d"
			fi
		done
		if id vetctl >/dev/null 2>&1; then
			if has userdel; then userdel vetctl; else deluser vetctl; fi
			say "removed user vetctl"
		fi
	else
		say "kept /etc/vetctl, /var/lib/vetctl, /var/cache/vetctl and the vetctl user (use --purge to remove them)"
	fi
	exit 0
}

[ "$UNINSTALL" -eq 1 ] && uninstall
[ "$PURGE" -eq 1 ] && die "--purge only works together with --uninstall"

case "$(uname -m)" in
x86_64 | amd64) ARCH="amd64" ;;
aarch64 | arm64) ARCH="arm64" ;;
armv7* | armv8l) ARCH="armv7" ;;
*) die "unsupported architecture $(uname -m) (supported: amd64, arm64, armv7)" ;;
esac

if [ -n "$VERSION" ]; then
	BASE="https://github.com/$REPO/releases/download/v$VERSION"
else
	BASE="https://github.com/$REPO/releases/latest/download"
fi
ASSET="vetctl_linux_$ARCH"

fetch() {
	if has curl; then
		curl -fsSL --proto '=https' --tlsv1.2 -o "$2" "$1"
	elif has wget; then
		wget -q -O "$2" "$1"
	else
		die "curl or wget is required"
	fi
}

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT INT TERM

say "Downloading $ASSET ${VERSION:+v$VERSION }from github.com/$REPO"
fetch "$BASE/$ASSET" "$TMP/vetctl" || die "download failed: $BASE/$ASSET"

if has minisign && [ -n "$PUBKEY" ]; then
	fetch "$BASE/$ASSET.minisig" "$TMP/vetctl.minisig" || die "signature download failed"
	minisign -Vm "$TMP/vetctl" -x "$TMP/vetctl.minisig" -P "$PUBKEY" >/dev/null ||
		die "signature verification FAILED; not installing"
	say "Signature verified with minisign"
else
	fetch "$BASE/checksums.txt" "$TMP/checksums.txt" || die "checksum download failed"
	want="$(awk -v f="$ASSET" '$2 == f || $2 == "*" f { print $1 }' "$TMP/checksums.txt")"
	[ -n "$want" ] || die "no checksum for $ASSET in checksums.txt"
	if has sha256sum; then
		got="$(sha256sum "$TMP/vetctl" | awk '{print $1}')"
	elif has shasum; then
		got="$(shasum -a 256 "$TMP/vetctl" | awk '{print $1}')"
	else
		die "sha256sum or shasum is required"
	fi
	[ "$want" = "$got" ] || die "checksum mismatch for $ASSET; not installing"
	say "Warning: verified the SHA-256 checksum only. Install minisign and set VETCTL_PUBKEY"
	say "         to also verify the release signature."
fi

install -d -m 0755 "$BIN_DIR"
install -m 0755 "$TMP/vetctl" "$BIN_DIR/vetctl.new"
mv -f "$BIN_DIR/vetctl.new" "$BIN_DIR/vetctl"
say "Installed $BIN_DIR/vetctl ($("$BIN_DIR/vetctl" version 2>/dev/null || echo unknown version))"

if ! id vetctl >/dev/null 2>&1; then
	nologin="$(command -v nologin || echo /sbin/nologin)"
	if has useradd; then
		useradd --system --no-create-home --home-dir /var/lib/vetctl --shell "$nologin" vetctl
	elif has adduser; then
		addgroup -S vetctl 2>/dev/null || true
		adduser -S -D -H -h /var/lib/vetctl -s "$nologin" -G vetctl vetctl
	else
		die "cannot create the vetctl user: neither useradd nor adduser found"
	fi
	say "Created system user vetctl"
fi

install -d -m 0755 -o root -g root /etc/vetctl /etc/vetctl/rules.d
install -d -m 0750 -o vetctl -g vetctl /var/lib/vetctl /var/lib/vetctl/scans /var/cache/vetctl

if [ "$NO_SCHEDULE" -eq 1 ]; then
	say "Skipped the daily scan setup (--no-schedule)"
elif has systemctl && [ -d /run/systemd/system ]; then
	cat >/etc/systemd/system/vetctl-scan.service <<EOF
# Installed by vetctl install.sh
[Unit]
Description=vetctl server health and security scan
Documentation=https://trc-loop.github.io/vetctl/
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
ExecStart=$BIN_DIR/vetctl scan
User=root
Nice=10
IOSchedulingClass=idle
TimeoutStartSec=1h
SuccessExitStatus=1 2 3
ProtectSystem=strict
ReadWritePaths=/var/lib/vetctl /var/cache/vetctl
ReadWritePaths=-/var/lib/prometheus/node-exporter
ProtectControlGroups=yes
ProtectClock=yes
RestrictRealtime=yes
LockPersonality=yes
UMask=0027
EOF
	cat >/etc/systemd/system/vetctl-scan.timer <<'EOF'
# Installed by vetctl install.sh
[Unit]
Description=Daily vetctl scan

[Timer]
OnCalendar=daily
RandomizedDelaySec=1h
Persistent=true

[Install]
WantedBy=timers.target
EOF
	systemctl daemon-reload
	systemctl enable --now vetctl-scan.timer >/dev/null
	say "Enabled vetctl-scan.timer (daily)"
elif [ -d /etc/cron.d ]; then
	minute="$(awk 'BEGIN { srand(); print int(rand() * 60) }')"
	cat >/etc/cron.d/vetctl <<EOF
# Installed by vetctl install.sh: daily scan
SHELL=/bin/sh
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
$minute 4 * * * root $BIN_DIR/vetctl scan --quiet >/dev/null 2>&1 || true
EOF
	chmod 0644 /etc/cron.d/vetctl
	say "Installed /etc/cron.d/vetctl (daily at 04:$minute)"
elif [ -d /etc/periodic/daily ]; then
	cat >/etc/periodic/daily/vetctl <<EOF
#!/bin/sh
# Installed by vetctl install.sh: daily scan
$BIN_DIR/vetctl scan --quiet >/dev/null 2>&1 || true
EOF
	chmod 0755 /etc/periodic/daily/vetctl
	say "Installed /etc/periodic/daily/vetctl"
else
	say "Warning: neither systemd nor cron found; schedule 'vetctl scan' yourself"
fi

say ""
say "Done. Next steps:"
say "  sudo vetctl scan        run the first scan now"
say "  vetctl status           see open findings"
say "  Docs: https://trc-loop.github.io/vetctl/"

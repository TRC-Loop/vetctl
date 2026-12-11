#!/bin/sh
# SPDX-FileCopyrightText: 2026 Arne K.
# SPDX-License-Identifier: EUPL-1.2
#
# vetctl installer.
#
#   curl -fsSL https://raw.githubusercontent.com/TRC-Loop/vetctl/main/packaging/install.sh | sudo sh
#
# Downloads the static vetctl binary for this machine from GitHub releases,
# verifies it, installs it and sets up a daily scan (systemd timer, or cron
# when systemd is not available). Run with --help for options.
#
# What it writes:
#   /usr/local/bin/vetctl                             the binary (see --bin-dir)
#   /etc/systemd/system/vetctl-scan.{service,timer}   with systemd
#   /etc/cron.d/vetctl or /etc/periodic/daily/vetctl  without systemd
#   /etc/vetctl/                                      config directory
#   /var/lib/vetctl/, /var/cache/vetctl/              reports, state and caches
#   system user "vetctl"                              used after a scan drops root
#
# Verification: when minisign is installed the binary's signature is checked
# against the release key (VETCTL_PUBKEY). Otherwise the installer asks
# whether to continue with only the SHA-256 checksum from the release, which
# protects against corrupted downloads but not against a tampered release.
# Without a terminal it stops there unless --yes is given.

set -eu

REPO="TRC-Loop/vetctl"
DOCS="https://trc-loop.github.io/vetctl"
# Release signing key (minisign). Overridable with VETCTL_PUBKEY.
PUBKEY="${VETCTL_PUBKEY:-RWSzGeZE4a/T5iU9Qk9D8KOw8BzfIG0FixoQ/jm/CAxYbaOaqVVpOMap}"
VERSION=""
BIN_DIR="/usr/local/bin"
UNINSTALL=0
PURGE=0
NO_SCHEDULE=0
NO_CONFIG=0
YES=0

# ---------------------------------------------------------------- output ---

# Colors only when stderr is a terminal and NO_COLOR is not set.
if [ -t 2 ] && [ -z "${NO_COLOR:-}" ] && [ "${TERM:-}" != "dumb" ]; then
	B="$(printf '\033[1m')"
	D="$(printf '\033[2m')"
	R="$(printf '\033[0m')"
	ORANGE="$(printf '\033[38;5;208m')"
	GREEN="$(printf '\033[32m')"
	YELLOW="$(printf '\033[33m')"
	RED="$(printf '\033[31m')"
	CYAN="$(printf '\033[36m')"
else
	B="" D="" R="" ORANGE="" GREEN="" YELLOW="" RED="" CYAN=""
fi

say()  { printf '%s\n' "$*" >&2; }
ok()   { printf '  %s✓%s %s\n' "$GREEN" "$R" "$*" >&2; }
note() { printf '  %s!%s %s\n' "$YELLOW" "$R" "$*" >&2; }
info() { printf '  %s·%s %s\n' "$D" "$R" "$*" >&2; }
step() { printf '\n%s%s%s\n' "$B" "$*" "$R" >&2; }
die() {
	printf '\n  %s✗ %s%s\n' "$RED$B" "$1" "$R" >&2
	[ $# -ge 2 ] && printf '    %s\n' "$2" >&2
	printf '\n    Need help? %s%s/getting-started/install/%s\n\n' "$CYAN" "$DOCS" "$R" >&2
	exit 1
}

banner() {
	say ""
	say "   ${B}[${ORANGE}v${R}${B}] vetctl${R}"
	say "   ${D}server health and security checks, read-only${R}"
	say ""
}

usage() {
	banner
	cat >&2 <<EOF
${B}Usage:${R} install.sh [options]

${B}Options:${R}
  --version X      install release X (default: latest)
  --bin-dir DIR    install the binary into DIR (default: /usr/local/bin)
  --no-schedule    do not set up the daily scan (timer or cron)
  --no-config      do not create /etc/vetctl/config.toml
  -y, --yes        answer yes to every question (also accepts installing
                   without a signature check when minisign is missing)
  --uninstall      remove the binary, timer units and cron job
  --purge          with --uninstall: also remove /etc/vetctl, /var/lib/vetctl,
                   /var/cache/vetctl and the vetctl user
  -h, --help       show this help

${B}Examples:${R}
  curl -fsSL https://raw.githubusercontent.com/$REPO/main/packaging/install.sh | sudo sh
  sudo sh install.sh --version 0.2.0 --no-schedule
  sudo sh install.sh --uninstall --purge
EOF
	say ""
}

# interactive reports whether questions can be asked. Works with
# "curl | sh" by reading from the terminal instead of stdin.
interactive() { { [ -r /dev/tty ] && [ -t 2 ]; } 2>/dev/null; }

# Ask a yes/no question; $2 is the default, y or n (default y). --yes
# answers yes; without a terminal the default is used.
confirm() {
	def="${2:-y}"
	[ "$YES" -eq 1 ] && return 0
	if ! interactive; then
		[ "$def" = "y" ]
		return
	fi
	if [ "$def" = "y" ]; then
		printf '%s %s[Y/n]%s ' "$1" "$D" "$R" >&2
	else
		printf '%s %s[y/N]%s ' "$1" "$D" "$R" >&2
	fi
	answer=""
	read -r answer </dev/tty || answer=""
	case "$answer" in
	y | Y | yes | YES | Yes) return 0 ;;
	"") [ "$def" = "y" ] ;;
	*) return 1 ;;
	esac
}

# The package command that installs minisign here, for hints.
minisign_hint() {
	if has apt-get; then echo "apt install minisign"
	elif has dnf; then echo "dnf install minisign  (from EPEL on RHEL)"
	elif has apk; then echo "apk add minisign"
	elif has pacman; then echo "pacman -S minisign"
	elif has zypper; then echo "zypper install minisign"
	else echo "see https://jedisct1.github.io/minisign/"
	fi
}

# ------------------------------------------------------------- arguments ---

while [ $# -gt 0 ]; do
	case "$1" in
	--version) [ $# -ge 2 ] || die "--version needs a value" "Example: --version 0.2.0"; VERSION="${2#v}"; shift 2 ;;
	--version=*) VERSION="${1#--version=}"; VERSION="${VERSION#v}"; shift ;;
	--bin-dir) [ $# -ge 2 ] || die "--bin-dir needs a value" "Example: --bin-dir /usr/bin"; BIN_DIR="$2"; shift 2 ;;
	--bin-dir=*) BIN_DIR="${1#--bin-dir=}"; shift ;;
	--no-schedule) NO_SCHEDULE=1; shift ;;
	--no-config) NO_CONFIG=1; shift ;;
	-y | --yes) YES=1; shift ;;
	--uninstall) UNINSTALL=1; shift ;;
	--purge) PURGE=1; shift ;;
	-h | --help) usage; exit 0 ;;
	*) die "Unknown option: $1" "Run with --help to see all options." ;;
	esac
done

has() { command -v "$1" >/dev/null 2>&1; }
has_systemd() { has systemctl && [ -d /run/systemd/system ]; }

banner

[ "$(uname -s)" = "Linux" ] ||
	die "vetctl runs on Linux only." "This machine reports $(uname -s)."
[ "$(id -u)" -eq 0 ] ||
	die "This installer needs root to install the binary and the daily scan." \
		"Try again with sudo:  curl -fsSL https://raw.githubusercontent.com/$REPO/main/packaging/install.sh | sudo sh"

# ------------------------------------------------------------- uninstall ---

uninstall() {
	step "Removing vetctl"
	if has_systemd; then
		systemctl disable --now vetctl-scan.timer vetctl-feeds.timer vetctl-watch.service >/dev/null 2>&1 || true
	fi
	removed=0
	for f in /etc/systemd/system/vetctl-scan.service /etc/systemd/system/vetctl-scan.timer \
		/etc/systemd/system/vetctl-feeds.service /etc/systemd/system/vetctl-feeds.timer \
		/etc/systemd/system/vetctl-watch.service /etc/cron.d/vetctl /etc/periodic/daily/vetctl \
		"$BIN_DIR/vetctl" "$BIN_DIR/vetctl.old"; do
		if [ -e "$f" ]; then
			rm -f "$f"
			ok "Removed $f"
			removed=1
		fi
	done
	has_systemd && systemctl daemon-reload || true
	if [ "$PURGE" -eq 1 ]; then
		for d in /etc/vetctl /var/lib/vetctl /var/cache/vetctl; do
			if [ -e "$d" ]; then
				rm -rf "$d"
				ok "Removed $d"
				removed=1
			fi
		done
		if id vetctl >/dev/null 2>&1; then
			if has userdel; then userdel vetctl; else deluser vetctl; fi
			ok "Removed the vetctl user"
		fi
	else
		info "Kept your config, reports and the vetctl user."
		info "Run again with ${B}--uninstall --purge${R} to remove those too."
	fi
	[ "$removed" -eq 1 ] || info "Nothing to remove, vetctl was not installed in $BIN_DIR."
	say ""
	say "  ${GREEN}${B}vetctl is uninstalled.${R} Thanks for trying it!"
	say ""
	exit 0
}

[ "$UNINSTALL" -eq 1 ] && uninstall
[ "$PURGE" -eq 1 ] && die "--purge only works together with --uninstall" "Run: sudo sh install.sh --uninstall --purge"

# ------------------------------------------------------------------ plan ---

case "$(uname -m)" in
x86_64 | amd64) ARCH="amd64" ;;
aarch64 | arm64) ARCH="arm64" ;;
armv7* | armv8l) ARCH="armv7" ;;
*) die "Your CPU architecture ($(uname -m)) is not supported yet." "Supported: amd64, arm64 and armv7. Please open an issue: https://github.com/$REPO/issues" ;;
esac

if [ -n "$VERSION" ]; then
	BASE="https://github.com/$REPO/releases/download/v$VERSION"
	WHAT="vetctl v$VERSION"
else
	BASE="https://github.com/$REPO/releases/latest/download"
	WHAT="the latest vetctl"
fi
ASSET="vetctl_linux_$ARCH"

if has_systemd; then
	SCHED="a daily scan with a systemd timer"
elif [ -d /etc/cron.d ]; then
	SCHED="a daily scan with cron"
elif [ -d /etc/periodic/daily ]; then
	SCHED="a daily scan with periodic"
else
	SCHED=""
fi
[ "$NO_SCHEDULE" -eq 1 ] && SCHED=""

UPGRADE=0
if [ -x "$BIN_DIR/vetctl" ]; then
	UPGRADE=1
	CURRENT="$("$BIN_DIR/vetctl" version 2>/dev/null | head -n 1 || true)"
fi

# ------------------------------------------------------------- questions ---

interactive && [ "$YES" -eq 0 ] && say "  A few questions first ${D}(Enter picks the capitalised answer)${R}:" && say ""

if [ -n "$SCHED" ]; then
	confirm "  Run a daily scan automatically ($SCHED)?" || SCHED=""
fi

MAKE_CONFIG=0
if [ "$NO_CONFIG" -eq 0 ] && [ ! -f /etc/vetctl/config.toml ]; then
	confirm "  Create /etc/vetctl/config.toml with every option explained? (vetctl also runs without one)" && MAKE_CONFIG=1
fi

# Without minisign only the checksum can be checked. It comes from the same
# place as the binary, so it catches broken downloads, not a tampered release.
VERIFY="signature"
if ! has minisign || [ -z "$PUBKEY" ]; then
	VERIFY="checksum"
	say ""
	note "minisign is not installed, so the release signature cannot be checked."
	info "Only the SHA-256 checksum would be checked. That catches a broken download,"
	info "but not a release that was tampered with. To check the signature, install"
	info "minisign first: ${B}$(minisign_hint)${R}"
	if ! confirm "  Continue with the checksum only?" n; then
		say ""
		if interactive || [ "$YES" -eq 1 ]; then
			say "  Nothing was changed. Install minisign and run the installer again."
		else
			say "  Nothing was changed. Without a terminal to ask, the installer stops here."
			say "  Install minisign (${B}$(minisign_hint)${R}), or pass ${B}--yes${R} to accept the checksum only."
		fi
		say ""
		exit 1
	fi
fi
say ""

say "  This will:"
if [ "$VERIFY" = "signature" ]; then
	say "    ${D}1.${R} download $WHAT for ${B}linux/$ARCH${R} and check its signature"
else
	say "    ${D}1.${R} download $WHAT for ${B}linux/$ARCH${R} and check its checksum"
fi
if [ "$UPGRADE" -eq 1 ]; then
	say "    ${D}2.${R} replace ${B}$BIN_DIR/vetctl${R} ${D}(${CURRENT:-installed})${R}"
else
	say "    ${D}2.${R} install it to ${B}$BIN_DIR/vetctl${R}"
fi
say "    ${D}3.${R} create the ${B}vetctl${R} system user and its directories"
n=4
if [ "$MAKE_CONFIG" -eq 1 ]; then
	say "    ${D}$n.${R} write ${B}/etc/vetctl/config.toml${R}"
	n=$((n + 1))
fi
if [ -n "$SCHED" ]; then
	say "    ${D}$n.${R} set up $SCHED"
fi
say ""
say "  ${D}vetctl only reads your system. It never changes or fixes anything on its own.${R}"
say ""

confirm "  Continue?" || { say ""; say "  No problem, nothing was changed."; say ""; exit 0; }

# -------------------------------------------------------------- download ---

fetch() {
	if has curl; then
		curl -fsSL --proto '=https' --tlsv1.2 -o "$2" "$1"
	elif has wget; then
		wget -q -O "$2" "$1"
	else
		die "Neither curl nor wget is installed." "Install one of them, for example: apt install curl"
	fi
}

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
trap 'say ""; say "  Interrupted, nothing was installed."; exit 130' INT
trap 'exit 143' TERM

step "Downloading"
fetch "$BASE/$ASSET" "$TMP/vetctl" ||
	die "Could not download $ASSET." "Check your network, or whether the release exists: $BASE/$ASSET"
size="$(wc -c <"$TMP/vetctl" | awk '{ printf "%.1f MB", $1 / 1048576 }')"
ok "Downloaded $ASSET ${D}($size)${R}"

if [ "$VERIFY" = "signature" ]; then
	fetch "$BASE/$ASSET.minisig" "$TMP/vetctl.minisig" ||
		die "Could not download the signature for $ASSET."
	minisign -Vm "$TMP/vetctl" -x "$TMP/vetctl.minisig" -P "$PUBKEY" >/dev/null 2>&1 ||
		die "The signature does not match. Nothing was installed." \
			"The download may have been tampered with. Please report this: https://github.com/$REPO/issues"
	ok "Signature verified with minisign"
else
	fetch "$BASE/checksums.txt" "$TMP/checksums.txt" ||
		die "Could not download checksums.txt for this release."
	want="$(awk -v f="$ASSET" '$2 == f || $2 == "*" f { print $1 }' "$TMP/checksums.txt")"
	[ -n "$want" ] || die "The release has no checksum for $ASSET."
	if has sha256sum; then
		got="$(sha256sum "$TMP/vetctl" | awk '{print $1}')"
	elif has shasum; then
		got="$(shasum -a 256 "$TMP/vetctl" | awk '{print $1}')"
	else
		die "Neither sha256sum nor shasum is installed, so the download cannot be checked."
	fi
	[ "$want" = "$got" ] ||
		die "The checksum does not match. Nothing was installed." "The download was corrupted or changed. Please try again."
	ok "Checksum verified ${D}(signature not checked, minisign is not installed)${R}"
fi

# --------------------------------------------------------------- install ---

step "Installing"
install -d -m 0755 "$BIN_DIR"
install -m 0755 "$TMP/vetctl" "$BIN_DIR/vetctl.new"
mv -f "$BIN_DIR/vetctl.new" "$BIN_DIR/vetctl"
NEW="$("$BIN_DIR/vetctl" version 2>/dev/null | head -n 1 || echo vetctl)"
if [ "$UPGRADE" -eq 1 ]; then
	ok "Updated $BIN_DIR/vetctl ${D}($NEW)${R}"
else
	ok "Installed $BIN_DIR/vetctl ${D}($NEW)${R}"
fi

if id vetctl >/dev/null 2>&1; then
	ok "System user vetctl already exists"
else
	nologin="$(command -v nologin || echo /sbin/nologin)"
	if has useradd; then
		useradd --system --no-create-home --home-dir /var/lib/vetctl --shell "$nologin" vetctl
	elif has adduser; then
		addgroup -S vetctl 2>/dev/null || true
		adduser -S -D -H -h /var/lib/vetctl -s "$nologin" -G vetctl vetctl
	else
		die "Could not create the vetctl user: neither useradd nor adduser is installed."
	fi
	ok "Created system user vetctl ${D}(scans drop to it after reading the system)${R}"
fi

install -d -m 0755 -o root -g root /etc/vetctl /etc/vetctl/rules.d
install -d -m 0750 -o vetctl -g vetctl /var/lib/vetctl /var/lib/vetctl/scans /var/cache/vetctl
ok "Prepared /etc/vetctl, /var/lib/vetctl and /var/cache/vetctl"

if [ -f /etc/vetctl/config.toml ]; then
	ok "Kept your config ${D}(/etc/vetctl/config.toml)${R}"
elif [ "$MAKE_CONFIG" -eq 0 ]; then
	info "No config file; vetctl uses its defaults. Create one later with: sudo vetctl config init"
elif "$BIN_DIR/vetctl" config init -q >/dev/null 2>&1; then
	ok "Wrote the config ${D}(/etc/vetctl/config.toml)${R}"
else
	info "Could not write a config file; vetctl uses its defaults (create one with: sudo vetctl config init)"
fi

# -------------------------------------------------------------- schedule ---

step "Scheduling"
if [ "$NO_SCHEDULE" -eq 1 ]; then
	info "Skipped, as asked (--no-schedule)"
elif [ -z "$SCHED" ] && { has_systemd || [ -d /etc/cron.d ] || [ -d /etc/periodic/daily ]; }; then
	info "Skipped, as you chose. Run the installer again to set it up later."
elif has_systemd; then
	cat >/etc/systemd/system/vetctl-scan.service <<EOF
# Installed by vetctl install.sh
[Unit]
Description=vetctl server health and security scan
Documentation=$DOCS/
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
	systemctl enable --now vetctl-scan.timer >/dev/null 2>&1
	ok "Daily scan enabled ${D}(systemctl list-timers vetctl-scan.timer)${R}"
elif [ -d /etc/cron.d ]; then
	minute="$(awk 'BEGIN { srand(); print int(rand() * 60) }')"
	cat >/etc/cron.d/vetctl <<EOF
# Installed by vetctl install.sh: daily scan
SHELL=/bin/sh
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
$minute 4 * * * root $BIN_DIR/vetctl scan --quiet >/dev/null 2>&1 || true
EOF
	chmod 0644 /etc/cron.d/vetctl
	ok "Daily scan at $(printf '04:%02d' "$minute") ${D}(/etc/cron.d/vetctl)${R}"
elif [ -d /etc/periodic/daily ]; then
	cat >/etc/periodic/daily/vetctl <<EOF
#!/bin/sh
# Installed by vetctl install.sh: daily scan
$BIN_DIR/vetctl scan --quiet >/dev/null 2>&1 || true
EOF
	chmod 0755 /etc/periodic/daily/vetctl
	ok "Daily scan enabled ${D}(/etc/periodic/daily/vetctl)${R}"
else
	note "No systemd or cron found, so no daily scan was set up."
	info "Schedule ${B}vetctl scan${R} with whatever runs jobs on this machine."
fi

# ------------------------------------------------------------------ done ---

say ""
if [ "$UPGRADE" -eq 1 ]; then
	say "  ${GREEN}${B}vetctl is up to date.${R}"
else
	say "  ${GREEN}${B}vetctl is installed.${R} Welcome!"
fi
say ""
say "  Next steps:"
say "    ${CYAN}sudo vetctl scan${R}        run your first scan now"
say "    ${CYAN}vetctl status${R}           see what needs attention"
say "    ${CYAN}vetctl show <id>${R}        details and the fix for one finding"
say ""
say "  Optional: get notified about new findings with ntfy, email, Matrix or"
say "  Pushover. Set it up in /etc/vetctl/config.toml."
say ""
say "  Docs:   ${CYAN}$DOCS/${R}"
say "  Issues: ${CYAN}https://github.com/$REPO/issues${R}"
say ""

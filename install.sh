#!/usr/bin/env bash
# GeoWall installer for Debian/Ubuntu.
#
#   curl -fsSL https://raw.githubusercontent.com/effectsoft-labs/geowall/main/install.sh | sudo bash
#
# Options (as arguments, e.g. `| sudo bash -s -- --uninstall`):
#   --uninstall        remove GeoWall rules, program and units (keeps config)
#   --purge            like --uninstall, and also delete config and cache
# Environment:
#   GEOWALL_REPO=owner/repo   GitHub repository   (default: effectsoft-labs/geowall)
#   GEOWALL_REF=main          branch or tag to install
#   GEOWALL_SRC=/path         install from a local checkout instead of GitHub
#
# Everything runs from main() at the very end, so a download that breaks off
# halfway runs nothing at all.
set -euo pipefail

REPO="${GEOWALL_REPO:-effectsoft-labs/geowall}"
REF="${GEOWALL_REF:-main}"
SRC="${GEOWALL_SRC:-}"
PREFIX=/opt/geowall
BIN=/usr/local/bin/geowall
UNIT_DIR=/etc/systemd/system
UNITS=(geowall.service geowall-docker.service geowall-late.service geowall-update.service geowall-update.timer)
OLD_UNITS=(geowall-stats.service)  # from pre-release versions
# Re-hooks GeoWall as soon as netfilter-persistent has loaded saved rules.
NFP_PLUGIN=/usr/share/netfilter-persistent/plugins.d/40-geowall

say() { printf '\033[1m==>\033[0m %s\n' "$*"; }
die() { printf 'geowall-install: %s\n' "$*" >&2; exit 1; }

have_systemd() { [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; }

remove_units() {
    if have_systemd; then
        systemctl disable --now "$@" >/dev/null 2>&1 || true
    fi
    for u in "$@"; do rm -f "$UNIT_DIR/$u"; done
}

# Remove the GeoWall block from ufw's rules files without GeoWall itself
# (if the program is already gone): ufw would not start with it at boot.
strip_ufw_blocks() {
    local f changed=no
    for f in /etc/ufw/before.rules /etc/ufw/before6.rules; do
        [ -f "$f" ] || continue
        local begins ends
        begins="$(grep -c '^# BEGIN GEOWALL' "$f" || true)"
        ends="$(grep -c '^# END GEOWALL' "$f" || true)"
        [ "$begins" = 0 ] && [ "$ends" = 0 ] && continue
        [ "$begins" = "$ends" ] || die "$f has unpaired GeoWall markers; please fix it by hand"
        sed -i '/^# BEGIN GEOWALL/,/^# END GEOWALL/d' "$f"
        changed=yes
    done
    if [ "$changed" = yes ] && command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q 'Status: active'; then
        ufw reload </dev/null >/dev/null || true
    fi
}

uninstall() {
    local purge="$1" geowall=""
    if [ -x "$BIN" ]; then geowall="$BIN"; elif [ -x "$PREFIX/bin/geowall" ]; then geowall="$PREFIX/bin/geowall"; fi
    if [ -n "$geowall" ]; then
        say "Removing GeoWall firewall rules"
        # Stop here if that fails: deleting the program would leave its rules
        # (and the ufw block that needs the sets at boot) with nothing to remove them.
        "$geowall" remove </dev/null || die "could not remove the GeoWall rules (see above); nothing was uninstalled"
    else
        strip_ufw_blocks
    fi
    remove_units "${UNITS[@]}" "${OLD_UNITS[@]}"
    rm -f "$NFP_PLUGIN"
    rmdir "$(dirname "$NFP_PLUGIN")" "$(dirname "$(dirname "$NFP_PLUGIN")")" 2>/dev/null || true  # if empty
    if have_systemd; then
        systemctl daemon-reload || true
    fi
    rm -f "$BIN"
    rm -rf "$PREFIX"
    if [ "$purge" = yes ]; then
        rm -rf /etc/geowall /var/lib/geowall
        rm -f /etc/ufw/before.rules.geowall.bak /etc/ufw/before6.rules.geowall.bak
        say "GeoWall purged."
    else
        say "GeoWall uninstalled (config kept in /etc/geowall)."
    fi
}

install_packages() {
    local missing=()
    command -v python3 >/dev/null 2>&1 || missing+=(python3)
    command -v ipset >/dev/null 2>&1 || missing+=(ipset)
    command -v iptables >/dev/null 2>&1 || missing+=(iptables)
    [ -s /etc/ssl/certs/ca-certificates.crt ] || missing+=(ca-certificates)  # data comes over HTTPS
    if [ -z "$SRC" ] && ! command -v curl >/dev/null 2>&1 && ! command -v wget >/dev/null 2>&1; then
        missing+=(curl)
    fi
    if [ ${#missing[@]} -gt 0 ]; then
        command -v apt-get >/dev/null 2>&1 || die "please install: ${missing[*]}"
        say "Installing packages: ${missing[*]}"
        export DEBIAN_FRONTEND=noninteractive
        # stdin is this script when piped from curl; never let apt read it
        apt-get update -qq </dev/null
        apt-get install -y -qq "${missing[@]}" </dev/null >/dev/null
    fi
    # -I: never import modules from the current directory (we are root)
    python3 -I -c 'import sys, curses; sys.exit(sys.version_info < (3, 7))' \
        || die "Python 3.7+ with the curses module is required"
}

fetch_sources() {
    local work="$1"
    if [ -n "$SRC" ]; then
        say "Installing from local source $SRC"
        cp -R "$SRC/." "$work/"
    else
        local url="https://github.com/$REPO/archive/$REF.tar.gz"
        say "Downloading $url"
        if command -v curl >/dev/null 2>&1; then
            curl -fsSL "$url" | tar -xz -C "$work" --strip-components=1
        else
            wget -qO- "$url" | tar -xz -C "$work" --strip-components=1
        fi
    fi
    [ -f "$work/geowall/cli.py" ] || die "downloaded archive does not look like GeoWall"
}

install_files() {
    local work="$1"
    say "Installing to $PREFIX"
    rm -rf "$PREFIX.new"
    mkdir -p "$PREFIX.new"
    cp -R "$work/geowall" "$work/bin" "$work/systemd" "$work/examples" "$PREFIX.new/"
    cp "$work/README.md" "$work/LICENSE" "$PREFIX.new/" 2>/dev/null || true
    find "$PREFIX.new" -name '__pycache__' -prune -exec rm -rf {} +
    chmod 755 "$PREFIX.new/bin/geowall"
    rm -rf "$PREFIX.old"
    if [ -d "$PREFIX" ]; then mv "$PREFIX" "$PREFIX.old"; fi
    mv "$PREFIX.new" "$PREFIX"
    rm -rf "$PREFIX.old"
    ln -sf "$PREFIX/bin/geowall" "$BIN"
    mkdir -p /etc/geowall/whitelists /var/lib/geowall

    remove_units "${OLD_UNITS[@]}"
    for u in "${UNITS[@]}"; do install -m 644 "$PREFIX/systemd/$u" "$UNIT_DIR/$u"; done
    # Also when netfilter-persistent isn't installed (yet): it then finds it.
    mkdir -p "$(dirname "$NFP_PLUGIN")"
    install -m 755 "$PREFIX/systemd/netfilter-persistent-plugin" "$NFP_PLUGIN"
    if have_systemd; then
        systemctl daemon-reload
        systemctl enable geowall.service geowall-docker.service >/dev/null 2>&1
        systemctl enable --now geowall-update.timer geowall-late.service >/dev/null 2>&1
    else
        say "systemd not running: units installed but not enabled"
    fi
}

main() {
    [ "$(id -u)" -eq 0 ] || die "must run as root (pipe into 'sudo bash')"
    if [ -n "$SRC" ]; then  # make GEOWALL_SRC=. mean this directory, not / after the cd
        SRC="$(cd "$SRC" 2>/dev/null && pwd)" || die "GEOWALL_SRC: no such directory: $GEOWALL_SRC"
    fi
    cd /  # nothing below may depend on, or load anything from, the caller's directory
    case "${1:-}" in
        --uninstall) uninstall no; return ;;
        --purge) uninstall yes; return ;;
        "") ;;
        *) die "unknown option: $1" ;;
    esac

    install_packages
    local work
    work="$(mktemp -d)"
    # shellcheck disable=SC2064  # expand $work now: it is local to main
    trap "rm -rf '$work'" EXIT
    fetch_sources "$work"
    install_files "$work"

    # An upgrade re-applies what was applied before; changes saved since then
    # still need `sudo geowall apply`.
    if [ -f /var/lib/geowall/applied.conf ]; then
        say "Re-applying the active configuration"
        "$BIN" update </dev/null || true
    elif [ -f /var/lib/geowall/state.json ]; then
        say "This version only keeps rules you have applied: run \`sudo geowall apply\` to activate yours"
    fi

    cat <<EOF

GeoWall $("$BIN" --version | awk '{print $2}') installed.

  sudo geowall            choose countries (tree view), save and apply
  sudo geowall status     show what is active
  sudo geowall apply      apply after editing /etc/geowall/geowall.conf
  sudo geowall remove     remove all GeoWall rules (until the next apply)

Lists are refreshed daily by geowall-update.timer.
EOF
}

main "$@"

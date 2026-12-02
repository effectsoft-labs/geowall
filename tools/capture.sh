#!/usr/bin/env bash
# Runs inside a throwaway container (see tools/screenshots.sh): installs
# GeoWall, drives the TUI and CLI, and writes raw ANSI captures to /out.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq && apt-get install -y -qq python3 ipset iptables tmux ca-certificates >/dev/null
GEOWALL_SRC=/src bash /src/install.sh >/dev/null

# TUI: allow only Europe, except Russia and Belarus, plus a trusted admin IP.
tmux new-session -d -s g -x 84 -y 28 "geowall; sleep 120"
sleep 5
k() { tmux send-keys -t g "$@"; sleep 0.4; }
k m
k Down; k Down; k Down; k Space; k Right
k /; k russia; k Enter; k Down; k Space; k Escape
k /; k belarus; k Enter; k Down; k Space; k Escape
k t; k 203.0.113.7; k Enter
k g; for _ in 1 2 3 4 5 6 7 8; do k Down; done
k s
tmux capture-pane -p -e -N -t g >/out/tui.ansi
k q

prompt() { printf '\033[1;32m$\033[0m %s\n' "$*"; }
{
    prompt sudo geowall apply
    # an SSH session from the trusted admin address, for the lockout check
    SSH_CONNECTION="203.0.113.7 51234 10.0.0.2 22" geowall apply 2>&1
    prompt sudo geowall status
    geowall status 2>&1
} >/out/cli.ansi

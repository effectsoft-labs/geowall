#!/usr/bin/env bash
# Regenerate the README screenshots (docs/*.svg). Needs Docker.
set -euo pipefail
cd "$(dirname "$0")/.."
out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT
docker run --rm --cap-add NET_ADMIN -e TERM=xterm-256color \
    -v "$PWD:/src:ro" -v "$out:/out" ubuntu:24.04 bash /src/tools/capture.sh
python3 tools/ansi2svg.py --title "sudo geowall" "$out/tui.ansi" docs/tui.svg
python3 tools/ansi2svg.py --title "bash" --cols 84 "$out/cli.ansi" docs/cli.svg
echo "wrote docs/tui.svg docs/cli.svg"

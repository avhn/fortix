#!/usr/bin/env bash
# Regenerate mobile app icons from assets/icon/art.py.
# Usage: build-mobile-icons.sh
# Requires python3, rsvg-convert and ImageMagick.
set -euo pipefail

# die reports a missing prerequisite and stops before replacing outputs.
die() {
    printf '%s\n' "$*" >&2
    exit 1
}

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
for TOOL in python3 rsvg-convert magick; do
    command -v "${TOOL}" >/dev/null || die "missing required tool: ${TOOL}"
done
WORK="$(mktemp -d)"
trap 'rm -rf "${WORK}"' EXIT
ART=(python3 -I "${REPO_ROOT}/assets/icon/art.py")

for MODE in square background foreground icon; do
    "${ART[@]}" "${MODE}" dark >"${WORK}/${MODE}.svg"
done
rsvg-convert -w 1024 -h 1024 "${WORK}/square.svg" -o "${WORK}/square.png"
magick "${WORK}/square.png" -alpha off -strip "${WORK}/icon.png"
rsvg-convert -w 432 -h 432 "${WORK}/background.svg" -o "${WORK}/android-icon-background.png"
# Scale the layer around its centre, leaving the arch within the 66% safe circle.
rsvg-convert -w 432 -h 432 "${WORK}/foreground.svg" -o "${WORK}/foreground.png"
magick "${WORK}/foreground.png" -resize 65% -gravity center -background none -extent 432x432 \
    "${WORK}/android-icon-foreground.png"

# Match the full-size master's portal and opening, including its layer transform.
cat >"${WORK}/monochrome.svg" <<'SVG'
<svg xmlns="http://www.w3.org/2000/svg" width="1024" height="1024" viewBox="0 0 1024 1024">
  <g transform="translate(512 512) scale(0.65) translate(-512 -512) scale(1.242718) translate(-100 -100)">
    <path fill="white" fill-rule="evenodd" d="M274 814 Q244 814 244 784 L244 470 A268 268 0 0 1 780 470 L780 784 Q780 814 750 814 Z M324 814 L324 470 A188 188 0 0 1 700 470 L700 814 Z"/>
  </g>
</svg>
SVG
rsvg-convert -w 432 -h 432 "${WORK}/monochrome.svg" -o "${WORK}/android-icon-monochrome.png"
rsvg-convert -w 512 -h 512 "${WORK}/icon.svg" -o "${WORK}/splash-icon.png"

for OUTPUT in icon android-icon-background android-icon-foreground android-icon-monochrome splash-icon; do
    install -m 0644 "${WORK}/${OUTPUT}.png" "${REPO_ROOT}/mobile/assets/${OUTPUT}.png"
done
printf 'mobile icon outputs written to mobile/assets\n'

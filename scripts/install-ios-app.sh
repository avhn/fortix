#!/usr/bin/env bash
# Build the iOS app on this Mac and install it on your own iPhone or iPad.
# Usage: install-ios-app.sh [--list | DEVICE]
# DEVICE is the name or identifier that --list shows; it is needed only with several devices.
# FORTIX_IOS_TEAM and FORTIX_IOS_BUNDLE_ID select your Apple developer team and app
# identifier. Xcode registers the device and both identifiers with that team.
set -euo pipefail

# die reports a missing prerequisite or a device that cannot be used.
die() {
    printf '%s\n' "$*" >&2
    exit 1
}

# devices lists paired iPhones and iPads as identifier, Developer Mode state and name.
devices() {
    xcrun devicectl list devices --json-output "${STAGING}/devices.json" >/dev/null || die 'Xcode could not list the devices'
    python3 -I - "${STAGING}/devices.json" <<'PYTHON'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as file:
    found = json.load(file)["result"]["devices"]
for device in found:
    hardware, state = device.get("hardwareProperties", {}), device.get("deviceProperties", {})
    paired = device.get("connectionProperties", {}).get("pairingState") == "paired"
    if hardware.get("platform") == "iOS" and hardware.get("reality") == "physical" and paired:
        print(hardware["udid"], state.get("developerModeStatus") or "unknown", " ".join(state.get("name", "").split()), sep="\t")
PYTHON
}

[[ $# -le 1 ]] || die 'usage: install-ios-app.sh [--list | DEVICE]'
[[ "$(uname -s)" == Darwin ]] || die 'Building an iOS app needs a Mac.'
xcrun --find devicectl >/dev/null 2>&1 || die 'Install Xcode from the App Store, open it once, and select it with xcode-select.'
for TOOL in go bun node pod python3; do
    command -v "${TOOL}" >/dev/null || die "${TOOL} is required; see docs/mobile.md"
done
if [[ -n "${FORTIX_IOS_TEAM:-}" && -z "${FORTIX_IOS_BUNDLE_ID:-}" ]]; then
    die 'Set FORTIX_IOS_BUNDLE_ID too, such as org.example.fortix: com.github.avhn.fortix belongs to another team.'
fi
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
STAGING="$(mktemp -d "${TMPDIR:-/tmp}/fortix-ios.XXXXXX")"
trap 'rm -rf "${STAGING}"' EXIT

FOUND="$(devices)"
if [[ "${1:-}" == --list ]]; then
    printf '%s\n' "${FOUND:-No paired iPhone or iPad.}"
    exit 0
fi
[[ -n "${FOUND}" ]] || die 'No paired iPhone or iPad. Connect it with a cable, unlock it, and tap Trust.'
MATCHES="$(awk -F '\t' -v wanted="${1:-}" 'wanted == "" || $1 == wanted || $3 == wanted' <<<"${FOUND}")"
[[ -n "${MATCHES}" ]] || die "No such device: ${1}. Run install-ios-app.sh --list."
[[ "${MATCHES}" != *$'\n'* ]] || die "Several devices match. Pass one of these identifiers:"$'\n'"${MATCHES}"
IFS=$'\t' read -r DEVICE MODE NAME <<<"${MATCHES}"
[[ "${MODE}" != disabled ]] || die "Turn on Developer Mode on ${NAME}: Settings > Privacy & Security > Developer Mode."

# The latest tag names the version; a copy without tags keeps the one in app.json.
if [[ -z "${FORTIX_VERSION:-}" ]] && TAG="$(git -C "${REPO_ROOT}" describe --tags --abbrev=0 --match 'v[0-9]*' 2>/dev/null)"; then
    export FORTIX_VERSION="${TAG#v}"
fi
printf 'Building Fortix %s for %s\n' "${FORTIX_VERSION:-}" "${NAME}"
FORTIX_IOS_TARGETS=ios "${REPO_ROOT}/scripts/build-mobile-core.sh" ios
cd "${REPO_ROOT}/mobile"
bun install --frozen-lockfile
bunx expo prebuild --platform ios --no-install --clean
(cd ios && pod install)
xcodebuild -workspace ios/Fortix.xcworkspace -scheme Fortix -configuration Release \
    -destination "id=${DEVICE}" -derivedDataPath ios/build -allowProvisioningUpdates -quiet build
xcrun devicectl device install app --device "${DEVICE}" ios/build/Build/Products/Release-iphoneos/Fortix.app
printf 'Fortix is installed on %s.\n' "${NAME}"

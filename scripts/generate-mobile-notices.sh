#!/usr/bin/env bash
# Emit notices for the Go, Metro and merged native dependencies of the release APK.
# Usage: generate-mobile-notices.sh [--check]
# Prepare the Android project with the same core AAR and Expo prebuild as the release.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MOBILE="${REPO_ROOT}/mobile"
OUTPUT="${MOBILE}/modules/fortix-tunnel/android/src/main/assets/THIRD_PARTY_NOTICES.txt"

# die reports an invalid invocation or a missing prerequisite.
die() {
    printf '%s\n' "${*}" >&2
    exit 1
}

[[ $# -eq 0 || ($# -eq 1 && "${1}" == --check) ]] || die 'usage: generate-mobile-notices.sh [--check]'
for TOOL in go node python3; do
    command -v "${TOOL}" >/dev/null || die "${TOOL} is required"
done
[[ -d "${MOBILE}/node_modules" ]] || die 'Run bun install in mobile first.'
[[ -s "${MOBILE}/modules/fortix-tunnel/android/libs/core.aar" ]] || die 'Run scripts/build-mobile-core.sh android first.'
[[ -x "${MOBILE}/android/gradlew" ]] || die 'Run bunx expo prebuild --platform android --no-install in mobile first.'
export ANDROID_HOME="${ANDROID_HOME:-${HOME}/Library/Android/sdk}"
[[ -d "${ANDROID_HOME}" ]] || die 'ANDROID_HOME is not an Android SDK.'

export LC_ALL=C GOMAXPROCS=2 GOFLAGS=-p=2 GOWORK=off GOENV=off
export GOAUTH=off GOPROXY=https://proxy.golang.org GOSUMDB=sum.golang.org
export EXPO_OFFLINE=1 EXPO_NO_TELEMETRY=1 EXPO_NO_DOTENV=1 CI=1
STAGING="$(mktemp -d "${TMPDIR:-/tmp}/fortix-mobile-notices.XXXXXX")"
trap 'rm -rf "${STAGING}"' EXIT
# Keep Metro's caches and any compiler scratch files out of shared temporary folders.
export TMPDIR="${STAGING}/tmp"
mkdir -p "${TMPDIR}"

# Use the target's dependency graph, not the go.mod tool requirements. Generated
# gomobile bindings add the bind/seq runtime; the Android JNI support is in that module.
GOOS=android GOARCH=arm64 CGO_ENABLED=1 go -C "${MOBILE}/core" list -mod=readonly -deps \
    -f '{{with .Module}}{{if and (not .Main) (ne .Path "github.com/avhn/fortix")}}{{printf "%s\t%s\t%s" .Path .Version .Dir}}{{end}}{{end}}' \
    . golang.org/x/mobile/bind/seq | sort -u | sed '/^$/d' >"${STAGING}/go-modules"
GOROOT="$(go -C "${MOBILE}/core" env GOROOT)"

# Reuse package caches without loading user-level Gradle properties or init scripts.
GRADLE_CACHE="${GRADLE_USER_HOME:-${HOME}/.gradle}"
export GRADLE_USER_HOME="${STAGING}/gradle"
mkdir -p "${GRADLE_USER_HOME}"
for DIR in caches wrapper; do
    mkdir -p "${GRADLE_CACHE}/${DIR}"
    ln -s "${GRADLE_CACHE}/${DIR}" "${GRADLE_USER_HOME}/${DIR}"
done
unset ANDROID_KEYSTORE_FILE ANDROID_KEYSTORE_PASSWORD ANDROID_KEY_ALIAS
(
    cd "${MOBILE}/android"
    ./gradlew --max-workers=2 --no-daemon --console=plain \
        -PreactNativeArchitectures=arm64-v8a,armeabi-v7a,x86_64 \
        -I "${REPO_ROOT}/scripts/mobile-notices.init.gradle" \
        "-Dfortix.notices.inventory=${STAGING}/android.json" :app:collectFortixReleaseNotices
)

python3 -I "${REPO_ROOT}/scripts/mobile-notices.py" "${MOBILE}" "${GOROOT}" "${STAGING}" \
    >"${STAGING}/THIRD_PARTY_NOTICES.txt"
if [[ "${1:-}" == --check ]]; then
    BASELINE="${OUTPUT}"
    [[ -f "${BASELINE}" ]] || BASELINE=/dev/null
    diff -u -L 'checked-in mobile notices' -L 'generated mobile notices' \
        "${BASELINE}" "${STAGING}/THIRD_PARTY_NOTICES.txt"
else
    mkdir -p "$(dirname "${OUTPUT}")"
    cp "${STAGING}/THIRD_PARTY_NOTICES.txt" "${OUTPUT}"
fi

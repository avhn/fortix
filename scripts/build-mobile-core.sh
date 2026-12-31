#!/usr/bin/env bash
# Bind the mobile core into the native library that the Expo module links.
# Usage: build-mobile-core.sh android|ios
# Android needs ANDROID_HOME and an NDK (ANDROID_NDK_HOME or the newest installed one);
# iOS needs Xcode. The output is ignored by git and replaced on every run.
set -euo pipefail

# die reports a missing prerequisite.
die() {
    printf '%s\n' "${*}" >&2
    exit 1
}

[[ $# -eq 1 ]] || die "usage: build-mobile-core.sh android|ios"
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODULE="${REPO_ROOT}/mobile/modules/fortix-tunnel"
TOOLS="$(mktemp -d "${TMPDIR:-/tmp}/fortix-gomobile.XXXXXX")"
trap 'rm -rf "${TOOLS}"' EXIT
export GOMAXPROCS="${GOMAXPROCS:-2}" GOFLAGS="${GOFLAGS:--p=2}"

cd "${REPO_ROOT}/mobile/core"
GOBIN="${TOOLS}" go install golang.org/x/mobile/cmd/gomobile golang.org/x/mobile/cmd/gobind
export PATH="${TOOLS}:${PATH}"

case "${1}" in
    android)
        export ANDROID_HOME="${ANDROID_HOME:-${HOME}/Library/Android/sdk}"
        [[ -d "${ANDROID_HOME}" ]] || die "ANDROID_HOME is not an Android SDK"
        if [[ -z "${ANDROID_NDK_HOME:-}" ]]; then
            ANDROID_NDK_HOME="$(find "${ANDROID_HOME}/ndk" -mindepth 1 -maxdepth 1 -type d | sort -V | tail -1)"
            export ANDROID_NDK_HOME
        fi
        mkdir -p "${MODULE}/android/libs"
        # Google Play requires 16 KiB page alignment for native libraries.
        gomobile bind -target="${FORTIX_ANDROID_TARGETS:-android/arm64,android/arm,android/amd64}" -androidapi 26 \
            -javapkg com.github.avhn.fortix -trimpath \
            -ldflags '-s -w -extldflags=-Wl,-z,max-page-size=16384' \
            -o "${MODULE}/android/libs/core.aar" .
        ;;
    ios)
        rm -rf "${MODULE}/ios/Core.xcframework"
        gomobile bind -target="${FORTIX_IOS_TARGETS:-ios,iossimulator}" -iosversion 16.4 -trimpath -ldflags '-s -w' \
            -o "${MODULE}/ios/Core.xcframework" .
        ;;
    *) die "unknown target: ${1}" ;;
esac

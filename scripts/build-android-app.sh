#!/usr/bin/env bash
# Build the unsigned Android release APK and Play upload bundle.
# Usage: build-android-app.sh TAG OUTPUT_DIR
# Dependency code runs here, so signing is a separate step: see sign-android-app.sh.
set -euo pipefail

# die reports a missing prerequisite or an invalid build output.
die() {
    printf '%s\n' "$*" >&2
    exit 1
}

[[ $# -eq 2 ]] || die 'usage: build-android-app.sh TAG OUTPUT_DIR'
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="${1#v}"
[[ "${VERSION}" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$ ]] || die 'invalid release version'
[[ -z "${ANDROID_KEYSTORE_FILE:-}${ANDROID_KEYSTORE_PASSWORD:-}" ]] || die 'refusing to run dependency code beside signing credentials'
: "${ANDROID_HOME:?ANDROID_HOME must point to an Android SDK}"
command -v bun >/dev/null || die 'bun is required'
mkdir -p "${2}"
OUTPUT="$(cd "${2}" && pwd)"
APK="fortix_${VERSION}_android-unsigned.apk"
AAB="fortix_${VERSION}_android-unsigned.aab"
for FILE in "${APK}" "${AAB}"; do
    [[ ! -e "${OUTPUT}/${FILE}" && ! -L "${OUTPUT}/${FILE}" ]] || die "output already exists: ${FILE}"
done

export FORTIX_VERSION="${VERSION}"
cd "${REPO_ROOT}/mobile"
bun -e 'import configure from "./app.config"; configure({ config: { name: "Fortix", slug: "fortix" } })'
FORTIX_ANDROID_TARGETS=android/arm64,android/arm,android/amd64 "${REPO_ROOT}/scripts/build-mobile-core.sh" android
bun install --frozen-lockfile
bunx expo prebuild --platform android --no-install --clean
cd android
# Expo's generated release build uses the debug key by default. Produce unsigned
# inputs so neither the APK nor the JAR-signed bundle retains a debug signature.
cat >>app/build.gradle <<'GRADLE'

androidComponents.finalizeDsl { androidDsl ->
    androidDsl.buildTypes.getByName('release').signingConfig = null
}
GRADLE
./gradlew :app:assembleRelease :app:bundleRelease \
    -PreactNativeArchitectures=arm64-v8a,armeabi-v7a,x86_64 --max-workers=2 --no-daemon

# The build has just installed the exact NDK whose runtime notice this compares.
"${REPO_ROOT}/scripts/generate-mobile-notices.sh" --check

NATIVE="${REPO_ROOT}/mobile/android/app/build/outputs"
[[ -s "${NATIVE}/apk/release/app-release-unsigned.apk" && -s "${NATIVE}/bundle/release/app-release.aab" ]] || die 'Gradle did not produce the release APK and bundle'
cp "${NATIVE}/apk/release/app-release-unsigned.apk" "${OUTPUT}/${APK}"
cp "${NATIVE}/bundle/release/app-release.aab" "${OUTPUT}/${AAB}"
printf 'Unsigned Android builds written to %s\n' "${OUTPUT}"

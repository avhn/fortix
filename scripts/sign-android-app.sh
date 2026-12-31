#!/usr/bin/env bash
# Sign the Android release APK and Play upload bundle made by build-android-app.sh.
# Usage: sign-android-app.sh TAG UNSIGNED_DIR OUTPUT_DIR
# Runs only SDK and JDK tools, never dependency code, because it holds the release key.
set +x
set -euo pipefail

# die reports a missing prerequisite or an invalid release artifact.
die() {
    printf '%s\n' "$*" >&2
    exit 1
}

[[ $# -eq 3 ]] || die 'usage: sign-android-app.sh TAG UNSIGNED_DIR OUTPUT_DIR'
VERSION="${1#v}"
[[ "${VERSION}" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$ ]] || die 'invalid release version'
: "${ANDROID_KEYSTORE_FILE:?ANDROID_KEYSTORE_FILE is required}"
: "${ANDROID_KEYSTORE_PASSWORD:?ANDROID_KEYSTORE_PASSWORD is required}"
: "${ANDROID_KEY_ALIAS:?ANDROID_KEY_ALIAS is required}"
[[ -f "${ANDROID_KEYSTORE_FILE}" && -r "${ANDROID_KEYSTORE_FILE}" && -s "${ANDROID_KEYSTORE_FILE}" ]] || die 'Android keystore is missing, unreadable or empty'
KEYSTORE="$(cd "$(dirname "${ANDROID_KEYSTORE_FILE}")" && pwd)/$(basename "${ANDROID_KEYSTORE_FILE}")"
export ANDROID_KEYSTORE_PASSWORD
: "${ANDROID_HOME:?ANDROID_HOME must point to an Android SDK}"
[[ -d "${ANDROID_HOME}/build-tools" ]] || die 'Android SDK build-tools are missing'
BUILD_TOOLS=''
while IFS= read -r TOOLS; do
    if [[ -x "${TOOLS}/zipalign" && -x "${TOOLS}/apksigner" ]]; then
        BUILD_TOOLS="${TOOLS}"
        break
    fi
done < <(find "${ANDROID_HOME}/build-tools" -mindepth 1 -maxdepth 1 -type d | sort -Vr)
[[ -n "${BUILD_TOOLS}" ]] || die 'Android SDK needs build-tools with zipalign and apksigner'
command -v jarsigner >/dev/null || die 'jarsigner is required'
UNSIGNED_APK="${2}/fortix_${VERSION}_android-unsigned.apk"
UNSIGNED_AAB="${2}/fortix_${VERSION}_android-unsigned.aab"
[[ -s "${UNSIGNED_APK}" && -s "${UNSIGNED_AAB}" ]] || die 'unsigned APK or bundle is missing'

mkdir -p "${3}"
OUTPUT="$(cd "${3}" && pwd)"
APK="fortix_${VERSION}_android.apk"
AAB="fortix_${VERSION}_android.aab"
for FILE in "${APK}" "${AAB}"; do
    [[ ! -e "${OUTPUT}/${FILE}" && ! -L "${OUTPUT}/${FILE}" ]] || die "output already exists: ${FILE}"
done
STAGING="$(mktemp -d "${OUTPUT}/.fortix-android.XXXXXX")"
trap 'rm -rf "${STAGING}"' EXIT

ZIPALIGN="${BUILD_TOOLS}/zipalign"
APKSIGNER="${BUILD_TOOLS}/apksigner"
if "${ZIPALIGN}" -c -P 16 4 "${UNSIGNED_APK}"; then
    cp "${UNSIGNED_APK}" "${STAGING}/aligned.apk"
else
    "${ZIPALIGN}" -P 16 4 "${UNSIGNED_APK}" "${STAGING}/aligned.apk"
fi
"${APKSIGNER}" sign --ks "${KEYSTORE}" --ks-key-alias "${ANDROID_KEY_ALIAS}" \
    --ks-pass env:ANDROID_KEYSTORE_PASSWORD --out "${STAGING}/${APK}" "${STAGING}/aligned.apk"
"${ZIPALIGN}" -c -P 16 4 "${STAGING}/${APK}"
CERTS="$("${APKSIGNER}" verify --print-certs "${STAGING}/${APK}")"
# Newer build-tools prefix the signer label with the signing scheme version.
SIGNER_DN='Signer( #[0-9]+)?:? certificate DN:'
grep -Eq "${SIGNER_DN}" <<<"${CERTS}" || die 'APK signer certificate not found'
if grep -Eiq "${SIGNER_DN} (.*, *)?CN=Android Debug(,|$)" <<<"${CERTS}"; then
    die 'refusing to publish an APK signed with the Android debug certificate'
fi
printf '%s\n' "${CERTS}"

jarsigner -keystore "${KEYSTORE}" -storepass:env ANDROID_KEYSTORE_PASSWORD \
    -signedjar "${STAGING}/${AAB}" "${UNSIGNED_AAB}" "${ANDROID_KEY_ALIAS}"
VERIFICATION="$(jarsigner -J-Duser.language=en -J-Duser.country=US -verify "${STAGING}/${AAB}")"
grep -Fxq 'jar verified.' <<<"${VERIFICATION}" || die 'Android bundle signature verification failed'
mv "${STAGING}/${APK}" "${STAGING}/${AAB}" "${OUTPUT}/"
printf 'Android release assets written to %s\n' "${OUTPUT}"

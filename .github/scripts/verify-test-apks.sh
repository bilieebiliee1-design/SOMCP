#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Verification only. A failed or incorrectly signed test APK must not be repaired by the test.
set -euo pipefail
: "${ANDROID_HOME:?Android SDK required}" "${STORE_FILE:?test keystore required}" \
  "${KEY_ALIAS:?test alias required}" "${STORE_PASSWORD:?test password required}"
apksigner="$ANDROID_HOME/build-tools/36.0.0/apksigner"
expected=$(keytool -exportcert -keystore "$STORE_FILE" -alias "$KEY_ALIAS" \
  -storepass:env STORE_PASSWORD | sha256sum | cut -d' ' -f1)
shopt -s nullglob
apks=(app/build/outputs/apk/release/*.apk)
if (( ${#apks[@]} == 0 )); then
  echo '::error::No release-format test APKs were built.'
  exit 1
fi
for apk in "${apks[@]}"; do
  report=$("$apksigner" verify --verbose --print-certs "$apk")
  for scheme in v2 v3; do
    if ! grep -Eq "^Verified using ${scheme} scheme .*: true$" <<< "$report"; then
      echo "::error::${apk##*/} does not have a verified $scheme signature."
      exit 1
    fi
  done
  if ! grep -Fxiq "Signer #1 certificate SHA-256 digest: $expected" <<< "$report"; then
    echo "::error::${apk##*/} was not signed by the current test identity."
    exit 1
  fi
  echo "Verified ${apk##*/}: v2, v3, and the disposable CI certificate."
done

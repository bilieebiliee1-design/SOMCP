#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Create a disposable identity. Routine CI must never read a distribution key.
set -euo pipefail
: "${RUNNER_TEMP:?temporary runner directory required}" "${GITHUB_ENV:?workflow environment file required}"
umask 077
scratch=$(mktemp -d -- "${RUNNER_TEMP%/}/somcp-test-signing.XXXXXXXX")
store="$scratch/ci.jks"
password=$(openssl rand -hex 32)
[[ "$password" =~ ^[[:xdigit:]]{64}$ ]]
printf '::add-mask::%s\n' "$password"
export CI_TEST_KEY_PASSWORD="$password"
keytool -genkeypair -storetype JKS -keystore "$store" -alias somcp-ci \
  -keyalg RSA -keysize 2048 -validity 30 \
  -storepass:env CI_TEST_KEY_PASSWORD -keypass:env CI_TEST_KEY_PASSWORD \
  -dname "CN=SOMCP CI test only"
printf 'STORE_FILE=%s\nKEY_ALIAS=somcp-ci\nSTORE_PASSWORD=%s\nKEY_PASSWORD=%s\n' \
  "$store" "$password" "$password" >> "$GITHUB_ENV"

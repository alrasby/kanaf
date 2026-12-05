#!/usr/bin/env bash
# Sign only an already-verified preview APK. GitHub holds a dedicated preview key.
set +x
set -euo pipefail
umask 077

candidate="${1:?preview APK required}"
output="${2:?output path required}"
expected_digest="${3:?APK digest required}"
expected_signer="${KANAF_PREVIEW_CERT_SHA256:-}"
expected_signer="${expected_signer//:/}"
if [[ ! "$expected_digest" =~ ^[a-fA-F0-9]{64}$ || ! "$expected_signer" =~ ^[a-fA-F0-9]{64}$ ||
      -z "${KANAF_PREVIEW_KEYSTORE_BASE64:-}" || -z "${KANAF_PREVIEW_PASSWORD:-}" ]]; then
    echo "Missing preview signing inputs or invalid pinned digest." >&2
    exit 2
fi
if [[ "$(sha256sum < "$candidate" | cut -d ' ' -f 1)" != "${expected_digest,,}" ]]; then
    echo "Preview APK digest differs from the verified build." >&2
    exit 2
fi
apksigner="${ANDROID_HOME:?Android SDK required}/build-tools/35.0.0/apksigner"
temporary="$(mktemp -d)"
trap 'rm -rf -- "$temporary"' EXIT
printf '%s' "$KANAF_PREVIEW_KEYSTORE_BASE64" | base64 --decode > "$temporary/preview.p12"
unset KANAF_PREVIEW_KEYSTORE_BASE64
"$apksigner" sign --ks "$temporary/preview.p12" --ks-key-alias kanaf-preview \
    --ks-pass env:KANAF_PREVIEW_PASSWORD --key-pass env:KANAF_PREVIEW_PASSWORD \
    --v4-signing-enabled false --out "$temporary/verified.apk" "$candidate"
unset KANAF_PREVIEW_PASSWORD
report="$("$apksigner" verify --min-sdk-version 26 --print-certs "$temporary/verified.apk")"
signer="$(awk -F': ' '/^Signer #[0-9]+ certificate SHA-256 digest:/ {print tolower($2)}' <<< "$report")"
if [[ "$signer" != "${expected_signer,,}" ]]; then
    echo "APK signer differs from the pinned preview certificate." >&2
    exit 2
fi
mv -- "$temporary/verified.apk" "$output"
printf 'Verified preview certificate SHA-256: %s\n' "$signer"

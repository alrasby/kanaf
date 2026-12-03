#!/usr/bin/env bash
# Runs on the isolated Play signing runner after the review bundle passes CI.
set +x
set -euo pipefail
umask 077
export LC_ALL=C

if [[ -z "${PLAY_UPLOAD_KEYSTORE_BASE64:-}" || -z "${PLAY_UPLOAD_PASSWORD:-}" ||
    ! "${PLAY_UPLOAD_CERT_SHA256:-}" =~ ^[0-9a-fA-F]{64}$ ]]; then
  echo "Configure both Play upload secrets and the public certificate fingerprint." >&2
  exit 2
fi

expected="${PLAY_UPLOAD_CERT_SHA256,,}"
app_signer="$(openssl x509 -in native-rebuild/rules/publisher/kanaf-app-signing-public.pem -outform DER |
  sha256sum | awk '{print $1}')"
if [[ "$app_signer" == "$expected" ]]; then
  echo "The Play upload key must be separate from Kanaf's app-signing key." >&2
  exit 2
fi

unsigned=Kanaf-Play-Review-arm64-unsigned.aab
signed=Kanaf-Play-Review-arm64-upload-signed.aab
read -r expected_aab name < unsigned-play/PLAY-SHA256SUMS.txt
[[ "$expected_aab" =~ ^[0-9a-f]{64}$ && "$name" == "$unsigned" ]]
(cd unsigned-play; printf '%s  %s\n' "$expected_aab" "$unsigned" | sha256sum -c -)
temporary="$(mktemp -d "${RUNNER_TEMP:?set the runner temporary folder}/kanaf-play.XXXXXX")"
trap 'rm -rf -- "$temporary"' EXIT
keystore="$temporary/upload.p12"
printf '%s' "$PLAY_UPLOAD_KEYSTORE_BASE64" | base64 --decode > "$keystore"
unset PLAY_UPLOAD_KEYSTORE_BASE64

jarsigner -keystore "$keystore" -storetype PKCS12 -storepass:env PLAY_UPLOAD_PASSWORD \
  -keypass:env PLAY_UPLOAD_PASSWORD -signedjar "$temporary/$signed" \
  "unsigned-play/$unsigned" kanaf-play-upload
unset PLAY_UPLOAD_PASSWORD

report="$(jarsigner -verify -verbose -certs "$temporary/$signed")"
[[ "$report" == *"jar verified."* && "$report" != *"unsigned entries"* ]]
cert="$(keytool -printcert -jarfile "$temporary/$signed" |
  awk '/^[[:space:]]*SHA256:/ { gsub(/:/,"",$2); print tolower($2) }')"
if [[ "$cert" != "$expected" ]]; then
  echo "The Play AAB does not have the configured upload certificate." >&2
  exit 2
fi
mkdir -p signed-play
mv -- "$temporary/$signed" "signed-play/$signed"
(cd signed-play; sha256sum "$signed" > SHA256SUMS.txt)

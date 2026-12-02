#!/usr/bin/env bash
# Run on the publisher's device. Android signing credentials stay local.
set +x
set -euo pipefail
umask 077

if [[ $# != 2 || ! "$2" =~ ^[0-9a-fA-F]{64}$ ]]; then
  echo "Usage: $0 UNSIGNED.apk EXPECTED_SHA256" >&2
  exit 2
fi
if [[ ! -t 0 || ! -t 1 ]]; then
  echo "An interactive terminal is required for the keystore password." >&2
  exit 2
fi

candidate="$1"
expected_digest="${2,,}"
certificate="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)/rules/publisher/kanaf-app-signing-public.pem"
keystore="$HOME/kanaf-app-signing/kanaf-direct-app.p12"
output="$(dirname -- "$candidate")/Kanaf-Owner-Candidate-arm64-signed.apk"
if [[ ! -f "$candidate" || ! -f "$keystore" || -e "$output" || -L "$output" ]]; then
  echo "Check that the unsigned APK and local keystore exist and the output does not already exist." >&2
  exit 2
fi
actual_digest="$(sha256sum < "$candidate" | awk '{print $1}')"
if [[ "$actual_digest" != "$expected_digest" ]]; then
  echo "The unsigned APK does not match the build's SHA-256." >&2
  exit 2
fi

temporary="$(mktemp -d "$(dirname -- "$candidate")/.kanaf-sign.XXXXXX")"
trap 'rm -rf -- "$temporary"' EXIT
jar_digest=00ef9948f843fe395d2440ae3ef41405b8040a6d5d46493bd1902ac0ee6deae7
jar="${ANDROID_HOME:-$HOME/AppData/Local/Android/Sdk}/build-tools/35.0.0/lib/apksigner.jar"
if [[ ! -f "$jar" ]]; then
  archive="$temporary/build-tools.zip"
  curl --fail --silent --show-error --location --proto '=https' --max-time 180 \
    --max-filesize 59878107 -o "$archive" https://dl.google.com/android/repository/build-tools_r35_windows.zip
  printf '%s  %s\n' '5753c679a1b90bcf6fbc9945a2ce39dfb9e74f1df0831a1e1866ae5b594326f0' "$archive" | sha256sum -c -
  jar="$temporary/apksigner.jar"
  unzip -p "$archive" android-15/lib/apksigner.jar > "$jar"
fi
printf '%s  %s\n' "$jar_digest" "$jar" | sha256sum -c -
expected_signer="$(openssl x509 -in "$certificate" -outform DER | sha256sum | awk '{print $1}')"
read -rs -p "Kanaf app-signing keystore password: " password
printf '\n'
printf '%s\n%s\n' "$password" "$password" |
  java -jar "$jar" sign --ks "$keystore" --ks-key-alias kanaf-direct-app \
    --ks-pass stdin --key-pass stdin --v4-signing-enabled false \
    --out "$temporary/signed.apk" "$candidate"
unset password
report="$(java -jar "$jar" verify --min-sdk-version 26 --print-certs "$temporary/signed.apk")"
signer="$(awk -F': ' '/^Signer #[0-9]+ certificate SHA-256 digest:/ {print tolower($2)}' <<< "$report")"
if [[ "$signer" != "$expected_signer" ]]; then
  echo "The APK signer does not match the pinned Kanaf certificate." >&2
  exit 2
fi
mv -- "$temporary/signed.apk" "$output"
printf 'Signed owner test APK: %s\n' "$output"
sha256sum "$output"

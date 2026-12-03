#!/usr/bin/env bash
# Run on the publisher's machine with OpenSSL, including Git Bash on Windows.
set +x
set -euo pipefail
umask 077

if [[ $# != 0 || ! -t 0 || ! -t 1 ]]; then
  echo "Run this command without arguments in an interactive terminal." >&2
  exit 2
fi
command -v openssl >/dev/null
directory="$HOME/kanaf-play-upload"
if [[ -e "$directory" || -L "$directory" ]]; then
  echo "An upload-key directory already exists. Keep the existing identity." >&2
  exit 2
fi

read -rs -p "New Play upload password (at least 12 characters): " password
printf '\n'
read -rs -p "Repeat password: " confirmation
printf '\n'
if [[ ${#password} -lt 12 || "$password" != "$confirmation" ]]; then
  echo "Use at least 12 characters and enter the same password twice." >&2
  exit 2
fi
unset confirmation

temporary="$(mktemp -d "$HOME/.kanaf-play-upload.XXXXXX")"
trap 'rm -rf -- "$temporary"' EXIT
mkdir -m 700 -- "$temporary/output"
cert="$temporary/output/kanaf-play-upload-public.pem"
bundle="$temporary/output/kanaf-play-upload.p12"

KANAF_TEMP_PASSWORD="$password" openssl req -new -x509 -newkey rsa:3072 \
  -sha256 -days 3650 -subj "/CN=Kanaf Play Upload" \
  -keyout "$temporary/upload-encrypted.pem" -out "$cert" -passout env:KANAF_TEMP_PASSWORD
KANAF_TEMP_PASSWORD="$password" openssl pkcs12 -export -name kanaf-play-upload \
  -inkey "$temporary/upload-encrypted.pem" -in "$cert" -out "$bundle" \
  -passin env:KANAF_TEMP_PASSWORD -passout env:KANAF_TEMP_PASSWORD
KANAF_TEMP_PASSWORD="$password" openssl pkcs12 -in "$bundle" -noout -passin env:KANAF_TEMP_PASSWORD
unset password

openssl x509 -in "$cert" -outform DER | openssl dgst -sha256 -r |
  awk '{print $1}' > "$temporary/output/kanaf-play-upload.sha256"
mv -T -- "$temporary/output" "$directory"
printf 'Play upload key created in %s\n' "$directory"
printf 'Public certificate SHA-256: '
cat -- "$directory/kanaf-play-upload.sha256"

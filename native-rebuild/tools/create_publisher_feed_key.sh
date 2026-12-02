#!/usr/bin/env bash
# Run on the publisher's trusted machine. The private key never leaves it.
set -euo pipefail
umask 077

if [[ $# != 1 || "$1" != /* ]]; then
  echo "Usage: $0 /absolute/path/to/new-offline-signing-directory" >&2
  exit 2
fi
if [[ ! -t 0 || ! -t 1 ]]; then
  echo "Use the publisher's interactive terminal to enter a passphrase." >&2
  exit 2
fi

# Resolve the existing parent before creating anything, including symlinks.
parent="$(cd -- "$(dirname -- "$1")" && pwd -P)"
directory="$parent/$(basename -- "$1")"
case "$(basename -- "$1")" in
  .|..) echo "Choose a new directory name." >&2; exit 2 ;;
esac
repo="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"
if [[ "$directory" == "$repo" || "$directory" == "$repo/"* ]]; then
  echo "The signing directory must be outside the repository." >&2
  exit 2
fi

# A directory that already exists can contain the active publisher identity.
mkdir -m 700 -- "$directory"
temporary=
cleanup() {
  local status=$?
  [[ -z "$temporary" ]] || rm -rf -- "$temporary"
  if (( status != 0 )); then
    rmdir -- "$directory" 2>/dev/null || true
  fi
}
trap cleanup EXIT
temporary="$(mktemp -d "$directory/.init.XXXXXX")"
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 \
  -aes-256-cbc -out "$temporary/publisher-private.pem"
# OpenSSL prompts for the private-key passphrase so a second entry confirms it
# can actually be opened before any public material is installed.
openssl pkey -in "$temporary/publisher-private.pem" -pubout -out "$temporary/publisher-public.pem"
openssl pkey -pubin -in "$temporary/publisher-public.pem" -outform DER > "$temporary/publisher-public.der"
openssl base64 -A -in "$temporary/publisher-public.der" > "$temporary/publisher-public.base64"
printf '\n' >> "$temporary/publisher-public.base64"
(
  cd -- "$temporary"
  openssl dgst -sha256 publisher-public.der
) > "$temporary/publisher-public.sha256"
for name in publisher-private.pem publisher-public.pem publisher-public.der publisher-public.base64 publisher-public.sha256; do
  mv -- "$temporary/$name" "$directory/$name"
done
printf 'Publisher key created in %s\n' "$directory"
cat -- "$directory/publisher-public.sha256"

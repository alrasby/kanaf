#!/usr/bin/env bash
# Owner-operated release signing; NEVER runs on untrusted public PR builds.
# Stage 1 builds signed *candidates*. Stage 2 verifies independently tested
# exact artifact bytes against a separate signed QA report.
set -euo pipefail
umask 077

root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

action="${1:-status}"
channel="${KANAF_RELEASE_DISTRIBUTION:-play}"
if [[ "$channel" != play && "$channel" != direct ]]; then
  echo "KANAF_RELEASE_BLOCKED: distribution must be play or direct" >&2
  exit 2
fi

if [[ "$action" == status || "$action" == build || "$action" == prepare-inputs ]]; then
  # Use the owner key pinned in source, without trusting key material from the feed host.
  publisher_key="rules/publisher/publisher-public.pem"
  encoded_key="$(openssl pkey -pubin -in "$publisher_key" -outform DER | openssl base64 -A)"
  export ORG_GRADLE_PROJECT_kanafSignaturePublicKeyBase64="$encoded_key"
  export ORG_GRADLE_PROJECT_kanafSignatureFeedHttpsUrl="https://raw.githubusercontent.com/alrasby/kanaf/publisher-feeds/signatures.zip"
  export ORG_GRADLE_PROJECT_kanafDomainFeedHttpsUrl="https://raw.githubusercontent.com/alrasby/kanaf/publisher-feeds/domains.zip"
  export ORG_GRADLE_PROJECT_kanafSignatureMinVersion="${ORG_GRADLE_PROJECT_kanafSignatureMinVersion:-1}"
  export ORG_GRADLE_PROJECT_kanafReleaseVersionCode="${ORG_GRADLE_PROJECT_kanafReleaseVersionCode:-4}"
  export ORG_GRADLE_PROJECT_kanafReleaseVersionName="${ORG_GRADLE_PROJECT_kanafReleaseVersionName:-1.0}"
  provenance=app/src/main/assets/native_rules_provenance.json
  ORG_GRADLE_PROJECT_kanafNativeClamRuleSha256="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["assets"]["production_clamav.hsb"])' "$provenance")"
  ORG_GRADLE_PROJECT_kanafNativeYaraRuleSha256="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["assets"]["production_yara.yar"])' "$provenance")"
  export ORG_GRADLE_PROJECT_kanafNativeClamRuleSha256 ORG_GRADLE_PROJECT_kanafNativeYaraRuleSha256
  export ORG_GRADLE_PROJECT_kanafSignatureAssets="${ORG_GRADLE_PROJECT_kanafSignatureAssets:-$root/app/build/verified-publisher-assets}"
fi

prepare_feed() {
  local url="$1" max_bytes="$2" output="$3" code
  code="$(curl --fail --silent --show-error --proto '=https' --max-time 45 \
    --retry 2 --max-filesize "$max_bytes" --output "$output" --write-out '%{http_code}' "$url")"
  [[ "$code" == 200 ]]
}

prepare_publisher_inputs() (
  set -euo pipefail
  local destination="$ORG_GRADLE_PROJECT_kanafSignatureAssets" temporary
  mkdir -p -- "$destination"
  temporary="$(mktemp -d "$destination/.publisher.XXXXXX")"
  trap 'rm -rf -- "$temporary"' EXIT

  prepare_feed "$ORG_GRADLE_PROJECT_kanafSignatureFeedHttpsUrl" 33570816 "$temporary/production_signatures.zip"
  prepare_feed "$ORG_GRADLE_PROJECT_kanafDomainFeedHttpsUrl" 2113536 "$temporary/domains.zip"
  python3 tools/signed_feed.py verify --zip "$temporary/production_signatures.zip" --public-key "$publisher_key"
  python3 tools/signed_feed.py verify --domains --zip "$temporary/domains.zip" --public-key "$publisher_key"
  # Retain the package only after both distributions' update feeds validate.
  mv -- "$temporary/production_signatures.zip" "$destination/production_signatures.zip"
)

apk_identity() {
  local apk="$1" tools listing verification certificate version
  tools="${ANDROID_HOME:?set trusted Android SDK}/build-tools/35.0.0"
  listing="$("$tools/aapt2" dump badging "$apk")" || return
  version="$(sed -n "s/^package: name='kanaf[.]nabdhserv[.]net' versionCode='\([1-9][0-9]*\)'.*/\1/p" <<< "$listing")"
  if [[ ! "$version" =~ ^[1-9][0-9]*$ ]]; then
    echo "Unexpected Kanaf application ID or version code: $apk" >&2
    return 2
  fi
  verification="$("$tools/apksigner" verify --min-sdk-version 26 --print-certs "$apk")" || return
  certificate="$(awk -F': ' '/^Signer #[0-9]+ certificate SHA-256 digest:/ {print tolower($2)}' <<< "$verification")"
  if [[ ! "$certificate" =~ ^[0-9a-f]{64}$ ]]; then
    echo "Expected exactly one valid app-signing certificate: $apk" >&2
    return 2
  fi
  printf '%s %s\n' "$certificate" "$version"
}

pinned_certificate() {
  local requested="${KANAF_APP_SIGNING_CERT_SHA256:-}" expected
  expected="$(openssl x509 -in rules/publisher/kanaf-app-signing-public.pem -outform DER |
    openssl dgst -sha256 -r | awk '{print $1}')" || return
  if [[ ! "$expected" =~ ^[0-9a-f]{64}$ ]]; then
    echo "Unable to read the pinned Kanaf app-signing certificate." >&2
    return 2
  fi
  if [[ -n "$requested" && "${requested,,}" != "$expected" ]]; then
    echo "Configured app-signing digest differs from the pinned Kanaf certificate." >&2
    return 2
  fi
  printf '%s\n' "$expected"
}

verify_pinned_apk() {
  local apk="$1" expected="$2" identity
  identity="$(apk_identity "$apk")" || return
  if [[ "${identity% *}" != "$expected" ]]; then
    echo "App-signing identity mismatch: $apk" >&2
    return 2
  fi
  printf '%s\n' "${identity##* }"
}

case "$action" in
  status)
    python3 tools/release_input_inventory.py --distribution "$channel"
    ;;
  prepare-inputs)
    prepare_publisher_inputs
    python3 tools/release_input_inventory.py --distribution "$channel"
    ;;
  build)
    if [[ "$channel" == direct ]]; then
      expected_app_signer="$(pinned_certificate)"
    fi
    prepare_publisher_inputs
    # Do not allow Gradle or signing to run at all if key materials and
    # independently audited production input files are not present.
    python3 tools/release_input_inventory.py --distribution "$channel" --strict
    : "${KANAF_OFFICIAL_CLAM_ASSETS:?set the absolute path prepared by tools/prepare_official_clamav.sh}"
    if [[ "$KANAF_OFFICIAL_CLAM_ASSETS" != /* ]] || ! command -v sigtool >/dev/null; then
      echo "KANAF_RELEASE_BLOCKED: an absolute ClamAV assets path and trusted sigtool are required" >&2
      exit 2
    fi
    for database in main daily bytecode; do
      info="$(LC_ALL=C sigtool --info "$KANAF_OFFICIAL_CLAM_ASSETS/official-clamav/$database.cvd")"
      if ! grep -Fxq 'Verification OK.' <<< "$info"; then
        echo "KANAF_RELEASE_BLOCKED: invalid official ClamAV signature for $database.cvd" >&2
        exit 2
      fi
    done
    export ORG_GRADLE_PROJECT_kanafReleaseDistribution="$channel"
    if [[ "$channel" == play ]]; then
      export ORG_GRADLE_PROJECT_kanafPlayDnsSecurityOnly=true
    else
      export ORG_GRADLE_PROJECT_kanafPlayDnsSecurityOnly=false
    fi
    if [[ -z "${ANDROID_HOME:-}" || ! -x "$ANDROID_HOME/build-tools/35.0.0/apksigner" ]]; then
      echo "KANAF_RELEASE_BLOCKED: trusted Android SDK apksigner 35.0.0 is required" >&2
      exit 2
    fi
    command -v jarsigner >/dev/null ||
      { echo "KANAF_RELEASE_BLOCKED: jarsigner unavailable" >&2; exit 2; }
    export PATH="$ANDROID_HOME/build-tools/35.0.0:$PATH"
    for so in libclamav.so libclammspack.so libyara_x_capi.so; do
      python3 tools/verify_arm64_elf.py --require-16kb \
        "app/src/main/jniLibs/arm64-v8a/$so"
    done
    bash tools/gradle_retry_429.sh --no-daemon \
      "-PkanafOfficialClamAssets=$KANAF_OFFICIAL_CLAM_ASSETS" \
      :app:verifyKanafProductionInputs :app:assembleRelease :app:bundleRelease
    apk="app/build/outputs/apk/release/app-release.apk"
    aab="app/build/outputs/bundle/release/app-release.aab"
    [[ -s "$apk" && -s "$aab" ]] ||
      { echo "KANAF_RELEASE_BLOCKED: missing signed APK/AAB" >&2; exit 2; }
    if [[ "$channel" == direct ]]; then
      verify_pinned_apk "$apk" "$expected_app_signer" >/dev/null
    else
      apksigner verify --min-sdk-version 26 --verbose --print-certs "$apk" >/dev/null
    fi
    signed_output="$(jarsigner -verify -verbose -certs "$aab")"
    if [[ "$signed_output" != *"jar verified."* ||
          "$signed_output" == *"unsigned entries"* ]]; then
      echo "KANAF_RELEASE_BLOCKED: AAB unsigned or contains unsigned entries" >&2
      exit 2
    fi
    sha256sum "$apk" "$aab"
    echo "SIGNED CANDIDATES ONLY: conduct real ARM64 hardware QA and obtain a separately signed final evidence report."
    ;;
  verify)
    : "${KANAF_QA_RELEASE_EVIDENCE:?independent hardware/model/Play evidence JSON required}"
    : "${KANAF_QA_RELEASE_SIGNATURE:?independent final QA signature required}"
    : "${KANAF_QA_PUBLIC_KEY_DER:?independently pinned QA public DER key required}"
    : "${KANAF_TRUSTED_QA_PUBLIC_KEY_DER_SHA256:?out-of-band QA key SHA-256 required}"
    if [[ -z "${ANDROID_HOME:-}" || ! -x "$ANDROID_HOME/build-tools/35.0.0/apksigner" ]]; then
      echo "KANAF_RELEASE_BLOCKED: apksigner 35.0.0 unavailable" >&2
      exit 2
    fi
    export PATH="$ANDROID_HOME/build-tools/35.0.0:$PATH"
    python3 tools/check_release_readiness.py \
      --evidence "$KANAF_QA_RELEASE_EVIDENCE" \
      --signature "$KANAF_QA_RELEASE_SIGNATURE" \
      --qa-public-key "$KANAF_QA_PUBLIC_KEY_DER" \
      --expected-qa-public-key-sha256 "$KANAF_TRUSTED_QA_PUBLIC_KEY_DER_SHA256" \
      --expected-distribution "$channel" \
      --apk "app/build/outputs/apk/release/app-release.apk" \
      --aab "app/build/outputs/bundle/release/app-release.aab"
    ;;
  verify-channel-identity)
    [[ "$#" -eq 3 ]] || { echo "Usage: $0 verify-channel-identity DIRECT.apk PLAY-DELIVERED.apk" >&2; exit 2; }
    expected="$(pinned_certificate)"
    verify_pinned_apk "$2" "$expected" >/dev/null
    verify_pinned_apk "$3" "$expected" >/dev/null
    echo "Both APKs use the pinned Kanaf application ID and app-signing certificate."
    ;;
  verify-update)
    [[ "$#" -eq 3 ]] || { echo "Usage: $0 verify-update INSTALLED.apk NEW.apk" >&2; exit 2; }
    expected="$(pinned_certificate)"
    old_version="$(verify_pinned_apk "$2" "$expected")"
    new_version="$(verify_pinned_apk "$3" "$expected")"
    if (( new_version <= old_version )); then
      echo "Update version code must increase ($old_version -> $new_version)." >&2
      exit 2
    fi
    echo "APK update identity verified ($old_version -> $new_version)."
    ;;
  *)
    echo "Usage: tools/build_approved_release.sh [status|prepare-inputs|build|verify|verify-channel-identity|verify-update]" >&2
    exit 2
    ;;
esac

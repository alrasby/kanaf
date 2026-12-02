# Kanaf threat-feed publisher checklist

This tooling prepares the signed SHA-256 and threat-domain feeds.
**Do not publish a release with the EICAR-only test fixture as a malware feed.**

## Permanent publisher environment

Use a trusted publisher machine for signing. Run from `native-rebuild` and give
the initializer an absolute path to a **new** private directory outside the checkout.
The parent directory must already exist.

```bash
bash tools/create_publisher_feed_key.sh /path/to/private/kanaf-publisher
```

Retain an encrypted offline backup of `publisher-private.pem` and store its
passphrase separately. Record the displayed SHA-256 fingerprint and verify it
when onboarding a build or restoring a backup. Only the PEM, DER or Base64
**public** material can be shared. The owner can sign future revisions from
this environment without changing the key used by installed apps.

The public GitHub branch `publisher-feeds` reserves stable HTTPS locations for
`signatures.zip` and `domains.zip`. The branch can be fetched without credentials.
Publish only packages independently verified with `publisher-public.pem` to
these paths, together with the public PEM. Leave a package path empty until a
verified package exists. Preserve both the key identity and each increasing feed
version in subsequent publications.

- Hash feed URL: `https://raw.githubusercontent.com/alrasby/kanaf/publisher-feeds/signatures.zip`
- Domain feed URL: `https://raw.githubusercontent.com/alrasby/kanaf/publisher-feeds/domains.zip`

The official release wrapper `tools/build_approved_release.sh` pins the
owner's public key from `rules/publisher/publisher-public.pem` and the stable
hash feed URL. Its initial version floor defaults to 1. Enable the domain URL
in release builds once a verified domain package is published.
If another publisher key was already pinned in a build, a change of signer
requires shipping a new app build with the new public key and testing its
upgrade from the previously installed feed. Keep the APK signing credentials
separate from the feed signing credentials.

## Sign the initial Android hash package

Run on the owner's trusted machine from the `native-rebuild` directory:

```bash
python3 tools/signed_feed.py export-bundled --output signatures.tsv
python3 tools/signed_feed.py sign --database signatures.tsv \
  --private-key "$HOME/kanaf-publisher/publisher-private.pem" --version 1 \
  --output signatures.zip
python3 tools/signed_feed.py verify --zip signatures.zip \
  --public-key "$HOME/kanaf-publisher/publisher-public.pem"
```

The export checks the committed provenance and prepares the 177 currently
bundled Android fingerprints. Publish the signed ZIP and retain the ESET
BSD-2-Clause notices. The ZIP contains data and signature proof only.

## Publisher operation (offline only)

1. License/validate each source of real threat hashes, track provenance, and
   validate against an independent benign corpus to measure false positives.
2. Generate a long-term RSA private signing key in an OFFLINE security-controlled
   environment. Protect it with encryption or a hardware security module, and
   never commit it or copy it to CI, an APK, or a web server. Derive an X.509
   SubjectPublicKeyInfo DER public key with OpenSSL.
3. Prepare a UTF-8 \`signatures.tsv\` file. Each non-comment record:
   \`<64-lowercase-SHA256-hex><TAB><evidence-derived-classification-label>\`.
   Keep under 32 MiB; ensure every hash and label is licensed, verified, and
   accurately classified; never infer malware from an extension or permission.
4. Sign offline:
   \`python3 tools/signed_feed.py sign --database signatures.tsv --private-key /secure/signing-private.pem --version 1 --output kanaf-signatures.zip\`
5. Verify independently with the publisher public key:
   \`python3 tools/signed_feed.py verify --zip kanaf-signatures.zip --public-key /secure/signing-public.pem\`
6. Host the ZIP over HTTPS at a **publisher-controlled URL**, without redirects.
   The build must pin only the verified public key through Gradle properties
   \`kanafSignaturePublicKeyBase64\` (DER Base64),
   \`kanafSignatureMinVersion\` (positive monotonic version),
   \`kanafSignatureFeedHttpsUrl\` (HTTPS ZIP URL). Release operations must
   increment version strictly on every new database and never redistribute
   unauthorised threat intelligence.
7. Before a release, verify the installed database via Android, fail/recover
   tests (truncated download, tampered digest, wrong signer, rollback),
   inspection of the resulting signed APK/AAB, and real threat/benign evaluation.

Fixture tests use short-lived synthetic keys. The **Kanaf Signed Updates Beta**
also verifies the existing version-1 ESET seed (30 Android hashes) over HTTPS
with its checked-in public key, bundles the verified ZIP, and exercises the
live update endpoint in Android instrumentation. The 177 bundled Android rules
remain available to the scanner. The seed endpoint is a public GitHub Raw URL
controlled by the project. Use the production publisher's own trusted key and
feed configuration for the Play and direct release builds.

**Remaining external inputs:** legally licensed curated real-malware feed,
owner-signed production packages, independently validated threat samples and false
positive results, hardware Android QA, Play Console sensitive permission
declarations, and signed release approval.

## Production first-use trust chain

When the app binary has an app-pinned minimum signature version and RSA public
key, `SignatureRepository.load()` now verifies
`assets/production_signatures.zip` on first use and atomically installs it.
Subsequent signed downloads/upgrades must be strictly newer; a corrupt ZIP,
wrong signer, missing key, missing asset, or legacy unverified state cannot
fall back to debug signatures. Test-only EICAR assets remain for debug engine
self-tests, NOT actual production file scans. For native scanning, the APK
requires separately hash-pinned `production_clamav.hsb` and
`production_yara.yar` assets. Their content still needs external licensing,
provenance, and accuracy audits before it can be designated production-ready.

## Monotonic app-upgrade recovery

The latest app binary can raise `KANAF_SIGNATURE_MIN_VERSION`. On the next
production scan, the repository checks the installed AtomicFile digest and
version, and—only when below the build floor—authenticates the newer
`production_signatures.zip` from the upgraded APK before replacing the
previous record. Corrupt stored state, untrusted publisher signatures,
rollback/same-version feeds and legacy unsigned state still fail closed.
Android instrumentation verifies first install, tamper, idempotence and
authenticated upgrade using temporary non-production keys.

## Signed threat domains

Use a reviewed list of lowercase domain names, one per line, with a final
newline. The DNS policy matches a listed name and its subdomains. Include
only domains that the publisher has validated as threats.

```bash
python3 tools/signed_feed.py sign --domains --database domains.txt \
  --private-key /secure/signing-private.pem --version 1 --output domains.zip
python3 tools/signed_feed.py verify --domains --zip domains.zip \
  --public-key /secure/signing-public.pem
```

Serve the ZIP over HTTPS without redirects. Set `kanafDomainFeedHttpsUrl`
and pin the publisher's public verification key using
`kanafSignaturePublicKeyBase64`. Domain and file-hash signatures cover
different format identifiers and use separate version sequences. Failed
downloads or validation preserve the last verified domain list.

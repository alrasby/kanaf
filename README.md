# Kanaf signed feeds

This branch hosts the bytes verified by Kanaf when it checks for updates.
Its reserved paths are `signatures.zip` for file hashes, `domains.zip` for
threat domains, and `publisher-public.pem` for the public verification key.

The published hash feed is version 1. It contains 177 Android SHA-256
indicators compiled from ESET Research's BSD-2-Clause data. See ESET-LICENSE
and the Kanaf source's native_rules_provenance.json for provenance.

Version 1 of the domain feed contains 5,017 currently listed domains
registered by CERT Polska in the seven days preceding the December 2,
2026 snapshot. See domains-provenance.json for data selection, source terms
and the payload digest. Coverage reflects the source's focus on campaigns
targeting Polish internet users. This snapshot is not a live mirror.

Each feed has its own increasing version sequence. Private keys and signing
credentials belong in the publisher's offline environment.

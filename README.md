# Kanaf signed feeds

This branch hosts the bytes verified by Kanaf when it checks for updates.
Its reserved paths are `signatures.zip` for file hashes, `domains.zip` for
threat domains, and `publisher-public.pem` for the public verification key.

The first publisher-signed production release is pending. The feed paths
remain empty until the publisher supplies signed data. Each feed has its own
increasing version sequence. Private keys and signing credentials belong in
the publisher's offline environment.

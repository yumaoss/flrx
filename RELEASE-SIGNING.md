# Release Signing Governance

FLYX release archives and `checksums.txt` use a detached Ed25519 signature verified by the
compiled-in public key(s) in `release-public-key.hex` and by the installer/one-click scripts.
The signed manifest contains a version marker (`# flyx-release-version: X.Y.Z`); a signature
for one release cannot be replayed under another version or trigger a silent downgrade.

## Current key

- Public key file: `release-public-key.hex` (64 hex chars; Ed25519 raw public key).
- Embedded copies in installers: `scripts/install-agent.sh`, `scripts/install-panel.sh`, and
  the panel one-click script template in `crates/flyx-panel/src/routes/node.rs`
  (`RELEASE_PUBKEYS_PEM`, supports multiple stacked PEM blocks).
- Private key: **must be held offline by the designated release owner only**, never committed,
  never placed on CI/build servers, never stored in the panel/agent DB or backups.
- Ownership confirmation (required before a public production release): the project owner must
  confirm in writing who holds the private key and that no other person/system has a copy. If
  the current key's custody cannot be proven, rotate to a new offline-generated key before
  publishing (see Rotation) and treat the old key as retired.

## Custody and backup

- Keep the private key on an offline machine or hardware token in a dedicated release account;
  release signing should require an explicit operator action per release.
- Maintain at least one encrypted offline backup in a separate secure location; document who
  can restore it and test restore periodically.
- Do not paste the private key into chat/issue trackers/build logs; commits and release tags
  should be signed by the release owner (and branch protection enabled on the default branch).
- Release steps: build everything -> generate `checksums.txt` with asset hashes -> add the
  version marker via `scripts/sign-release.sh checksums.txt <key.pem> <version>` -> upload
  `checksums.txt`, `checksums.txt.sig` and archive assets together.

## Rotation (planned)

1. Generate a new Ed25519 key offline (e.g. `openssl genpkey -algorithm ED25519 -out new.pem`).
2. Add the new public key as a new non-comment line in `release-public-key.hex` **alongside**
   the old key, and append the corresponding PEM block to `RELEASE_PUBKEYS_PEM` in all three
   embedded script locations. Add tests verify both keys parse.
3. Publish a transition release signed with the **old** key (so existing old binaries/scripts
   accept it) that contains the new verifier. Existing nodes must be upgraded/install script
   rerun to get the new verifier.
4. Sign the next release with the new key; after the supported upgrade window, remove the old
   key line/PEM so future builds reject it.
5. Verify with `cargo test -p flyx-common release::` plus an end-to-end install in staging.

## Compromise / revocation

- Old binaries only trust the keys compiled into them; revocation is effective only after
  nodes receive a new release/script from a trusted channel.
- On suspected private-key compromise: stop publishing with the old key; remove it from the
  repository and future build inputs; publish a new key and security advisory with an
  out-of-band verified release path; ask operators to rerun the install script/root-side
  verification from the advisory source; inspect release assets for unexpected uploads; rotate
  any server/panel credentials that could have been exposed. Never publish a new release signed
  by the compromised key.

## Operational checks before a production release

- Confirm `release-public-key.hex` matches the embedded PEM blocks and the offline owner's key.
- Confirm the signed `checksums.txt` contains exactly one matching version marker and matches
  the `Cargo.toml`/`vite-frontend/.env.production` version being released.
- Confirm all release assets fail verification when tampered and an old signed manifest is
  rejected under a newer version URL.

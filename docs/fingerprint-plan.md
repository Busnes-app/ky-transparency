# D7 step 5: fingerprint and safety-number integration plan

**Scope:** planning only. This can ship before the service or real witnesses. It does not
turn on hosted key transparency, mark an unlogged key as logged, or authorize group expansion.

## Shared encoding in ky-primitives

Add `kt.SafetyNumber(appLabel, a, b)` and its `cmd/pqwasm` binding. Use the existing 32-byte
fingerprints as bytes, not the apps' formatted text. For v1, propose sorting the two inputs
lexicographically, binding a fixed version domain (`ky-kt/safety-number/v1`) and a distinct
fixed app label (`kymessages`, `kynotes`, `kydrive`), and hashing the two fixed-width inputs
with SHA-256. Define the display as the hash interpreted as an unsigned big-endian integer,
reduced modulo 10^60, zero-padded to 60 digits, and split into twelve groups of five. Propose
an offline QR payload containing the version, app label, and the full digest. QR verification
recomputes the expected digest for this local contact; it must not open a URL, transfer a key,
or trust a peer identifier supplied by the QR. Freeze byte framing, canonical QR text and input
validation with shared Go and browser vectors before any app ships. Keep existing individual
fingerprint values unchanged.

## App integration

| App | Compare | Display and enforce |
| --- | --- | --- |
| KyMessages | Existing account master fingerprint; never a device key or device-list digest. | Extend the member list, contact profile, and existing key-change prompt. Do not clear verification for device-list churn alone. Apply the account-key decision before session or call key shares. |
| KyNotes | Existing account identity fingerprint; never a notebook authority key or an ephemeral phone/link key. | Show it in notebook membership, member profile and the identity-change prompt. Apply the decision before creating or accepting member envelopes; the signed steward/authority policy still applies. |
| KyDrive | `vault.Key.Fingerprint()` of the complete user vault key (recipient and signing). | Show it in vault members, member profile and recovery/key-change notice. Apply the decision before individual wraps, group-expansion wraps and device-link key transfer; Drive's vault-head witness still applies. |

Persist a manual verification against the local and peer account identities and exact key pins,
scoped to app and org. Display **not in the key log**, **logged**, and **verified** separately;
for self-hosted origins with KT off keep existing TOFU and offer comparison without claiming
logging. Once hosted KT is required, manual comparison must not bypass a missing/failed proof.
Preserve verification across an actually checked, old-key-authorized `rotate` with uninterrupted
history and show a notice. On reset, unmatched pins, or a key change without that proof, clear
verification and stop new key flow until the user accepts the change. Continue decrypting keys
already held. Do not auto-accept a hosted key just because a QR or fingerprint compares equal.

## Proof before rollout

Run common Go/Wasm vectors for swapped users, app separation, leading zeros, malformed QR,
wrong account and changed digest. In each app, prove same numbers from both sides, a scanner
rejects the wrong contact, verified state survives reload but not reset, unapproved changes
block actual new wraps, and decrypting existing data still works. Include keyboard/screen-reader
operation and grouped digits that can be copied without losing leading zeros. Ship individually;
no client trust-root or witness changes are part of this plan.

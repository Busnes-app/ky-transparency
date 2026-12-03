# ky-transparency

The key-transparency log for the Ky suite (owner decision D7). Clients check that the key
a server hands them is the one every other client in the cell sees, and that independent
witnesses have cosigned that view.

The design is the key-transparency spec in
[ky-primitives](https://github.com/Busnes-app/ky-primitives), at
`docs/superpowers/specs/2026-11-29-key-transparency-design.md`.

The map, epoch log, checkpoint and policy libraries use the Go standard library only.
The log process uses Go 1.27, pgx, and ky-primitives for suite wire formats and signing.

## Packages

| Package | What it is |
| --- | --- |
| `smt` | The map: a sparse Merkle tree of depth 256 over opaque labels, with versioned leaves, inclusion and absence proofs. |
| `epochlog` | The log of map roots: an RFC 6962 tree with inclusion and consistency proofs, and the epoch leaf encoding. |
| `policy` | The client's witness threshold, and `CheckTransition`, which refuses a witness-list change that lets old and new client releases accept disjoint quorums. |

`testdata/vectors.json` is the contract other implementations (the ky-primitives `kt`
package, the browser build) must match.

## Status

The service supports `kymessages.master`, `kymessages.devices`, `kynotes.identity`, and
`kydrive.user-key`. `kynotes.authority` is refused until the KyNotes integration defines
how a submit carries the signed authority record and proves the previous steward. Enterprise
steward kinds and the witness evidence endpoint are not shipped. No production witness pins
or app rollout are included. See [the fingerprint plan](docs/fingerprint-plan.md) for step 5.

## Run a cell log

Build `cmd/kt-log`, or build the non-root distroless `Dockerfile` for Linux amd64/arm64.
Run `kt-log -config FILE -listen ADDR` behind HTTPS. The private JSON config contains:

- `cell`, `origin` (ending in `/CELL`), `log_name`, `issuer` (HTTPS KyIdentity), and
  `app_clients` (map from `kymessages`, `kynotes`, `kydrive` to registered suite OAuth client
  IDs). The app sends its own `client_secret_basic` on private routes. The log uses that
  credential with KyIdentity's `/api/suite/orgs` and checks the authoritative home region.
- `database`: the cell's own PostgreSQL connection string, role and database. Use a verified
  TLS connection on a network, not `sslmode=disable`. The process initializes its own tables.
  Do not reuse a database across cells or reuse keys after unrelated journal loss.
- `log_key_file`: 96 raw bytes from secret provisioning (Ed25519 log seed, ML-DSA seed,
  Ed25519 HybridSig seed, in that order). Keep both config and key files inaccessible to
  other users, including inside the container. Mount read-only. Optional `retire_keys`
  maps app names to tagged HybridSig public keys, in base64, for app-signed retirements.
- `witnesses`: array of `{url, vkey, staff}`; `url` is the HTTPS submission prefix above
  `add-checkpoint`. Set `staff:true` for exactly one. `policy` is a witness policy as below;
  it must include a strict majority of the configured independent witnesses. Give every
  witness a different key and a separate operator for independent keys.
- `object_storage`: `{endpoint, bucket, region, access_key, secret_key}`. The service writes
  under `kt/cells/CELL/` and requires strong ETags and conditional PUTs. Publish only that
  cell's `checkpoint` and `tile/` at a static HTTPS origin separate from the app servers.
  Serve `checkpoint` as `text/plain; charset=utf-8` with a short or no cache lifetime, and
  tiles as `application/octet-stream` with immutable caching. Do not expose uploads or list
  the bucket. Keep the checkpoint outside rollback of the cell DB; recovery must not fork it.

`POST /v1/statements` takes `{label, statement}` (64 lowercase hex digits and the canonical
ky-primitives `kt.Statement` JSON object). It returns `202` to queue, `409` when the version
or predecessor is not the current queued tail. The first tick creates an empty-map genesis
so that the first enrollment can verify absence. Later 60-second ticks take the oldest
eligible queued statements (at most one per label and 256 total). Idle ticks renew signatures
without adding an epoch.

`GET /v1/lookup?label=…&org=…&subject=…&kind=…` recomputes the label and checks the app's
org access even for absence. Optional `from_version` is exclusive, and `previous_size`
requests a consistency proof from a client's own pin. The response flattens the ky-primitives
`ViewProof` and `Entry` and includes the leaf and ordered base64 canonical `chain`. Resume
at `next_version` if present; do not use a key until the entire required chain verifies.
A retirement returns an opaque leaf and no body; this is not absence or a usable key.
New API reads stop returning the retired bodies before the static checkpoint advances. The
static copy can lag while a copy is retried. The app must retire all labels on erasure and
coordinate backup and WAL retention. Apps still check that a device-list digest verifies with
the contemporaneous master; those statements are separate labels and can land in different
epochs.

`GET /v1/checkpoint` and `/v1/tile/…` are public and serve the witnessed head and C2SP
hash tiles and entry bundles. `GET /v1/changes/{epoch}` is only for configured audit keys;
`kt-witness` signs an origin-, epoch- and time-bound request and checks old/new proofs and
replays the map. During a witness outage the service does not publish unsigned updates.
Clients still verify both log signatures, their own pinned policy, freshness, and continuity.

**Chart / Service follow-up:** one DB/role and bucket prefix per cell, mounted secrets and
CA trust, HTTPS ingress with only checkpoint and tiles unauthenticated, app-network ingress
for submit/lookup, and a private authenticated route reachable by auditing witnesses. Permit
egress only to the configured DB, KyIdentity, static bucket and witnesses. Set readiness to
reflect database availability; checkpoint availability separately reflects quorum. Alert on
missed refreshes and watch journal replay cost, DB/WAL retention and the witness's 64 MiB
state ceiling. A real PostgreSQL restore drill, object-store provider qualification, witness
onboarding, and app-integration verification are required before hosted enablement.

## Run an auditing witness

Build with `go build ./cmd/kt-witness`. Use one trusted config and private state directory
per cell. For example (replace the placeholder key and dates):

```json
{
  "cell": "test-cell",
  "origin": "log.example.org/test-cell",
  "log_vkey": "<pinned C2SP Ed25519 verifier key>",
  "witness_name": "witness.example.org",
  "policy_history": [{
    "name": "example-policy",
    "groups": [{"witnesses": ["witness.example.org"], "threshold": 1}],
    "released": "2026-12-01T00:00:00Z",
    "not_after": "2027-12-01T00:00:00Z"
  }]
}
```

- `kt-witness keygen -config config.json -state ./state` creates a new state directory and
  prints the witness verifier key. It never imports a key or resets existing state.
- `kt-witness serve -config config.json -state ./state` exposes C2SP `POST /add-checkpoint`
  behind an HTTPS reverse proxy. Add `log_url` to the config: the fixed HTTPS URL up to and
  including `/v1`, reachable for signed change-set requests.
- `kt-witness cosign -config config.json -state ./state < request.json` checks policy history
  and verifies and audits the checkpoint before emitting its C2SP cosignature. A request
  contains `checkpoint` (the log-signed note) and `epochs` (the new epochs in order; empty
  when refreshing the current checkpoint). Each epoch contains `index` (zero-based), `time`
  (Unix seconds), and `changes` (new leaves with `label`, `version`, and `statement`, the two
  hashes in hex).

On refusal the command exits nonzero, prints the reason to stderr, and emits no signature.
The command replays a bounded local history from genesis (64 MiB of JSON). Do not restore
an older snapshot or copy the key to another process or machine. If current state is lost,
retire the key and run a new key ceremony.

## Checks

```sh
go vet ./...
go test -race -count=1 ./...
```

## Licence

MIT, see [LICENSE](LICENSE).

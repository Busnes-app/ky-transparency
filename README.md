# ky-transparency

The key-transparency log for the Ky suite (owner decision D7). Clients check that the key
a server hands them is the one every other client in the cell sees, and that independent
witnesses have cosigned that view.

The design is the key-transparency spec in
[ky-primitives](https://github.com/Busnes-app/ky-primitives), at
`docs/superpowers/specs/2026-11-29-key-transparency-design.md`.

The root module uses the Go standard library only.

## Packages

| Package | What it is |
| --- | --- |
| `smt` | The map: a sparse Merkle tree of depth 256 over opaque labels, with versioned leaves, inclusion and absence proofs. |
| `epochlog` | The log of map roots: an RFC 6962 tree with inclusion and consistency proofs, and the epoch leaf encoding. |
| `policy` | The client's witness threshold, and `CheckTransition`, which refuses a witness-list change that lets old and new client releases accept disjoint quorums. |

`testdata/vectors.json` is the contract other implementations (the ky-primitives `kt`
package, the browser build) must match.

## Status

Build step 1 of the spec. The Linux witness audits log-signed checkpoints offline. The log
service and the witness's public HTTP and evidence endpoints are not implemented yet.

## Run an offline witness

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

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

Build step 1 of the spec. Not ready for use: there is no log service, no checkpoint
signing and no witness yet.

## Checks

```sh
go vet ./...
go test -race -count=1 ./...
```

## Licence

MIT, see [LICENSE](LICENSE).

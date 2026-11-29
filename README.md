# ky-transparency

The key-transparency log for the Ky suite (owner decision D7). Clients check that the key
a server hands them is the one every other client in the cell sees, and that independent
witnesses have cosigned that view.

The design is the key-transparency spec in
[ky-primitives](https://github.com/Busnes-app/ky-primitives), at
`docs/superpowers/specs/2026-11-29-key-transparency-design.md`.

The root module uses the Go standard library only.

## Status

Nothing here is ready for use. Build step 1 (the map, the epoch log, their proofs and the
witness policy) is under way.

## Checks

```sh
go vet ./...
go test -race -count=1 ./...
```

## Licence

MIT, see [LICENSE](LICENSE).

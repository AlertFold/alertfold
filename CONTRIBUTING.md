# Contributing

Issues are welcome. **Code is not accepted yet**: there will be a contributor
license agreement first, so that the project can also be offered under other
licenses.

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check
node --test crates/alertfold-server/tests/js/   # the template editor, without packages

cd web && bun install
bun run lint && bun run test && bun run build
```

The pages are in `web`, and `bun run build` leaves them in `web/dist`, from where
`cargo build --release` puts them in the binary. A debug build reads them from
there each time. To change them, run Alertfold and, in `web`,
`ALERTFOLD_URL=http://127.0.0.1:8080 bun run dev`.

Their types are made from the Rust ones. After changing what `api.rs` answers:
`UPDATE_TYPES=1 cargo test -p alertfold-server types_of_the_pages`.

- `crates/alertfold-sdk` (Apache-2.0) is the event format and the client. It
  never depends on the server, or on anything copyleft.
- `crates/alertfold-server` (AGPL-3.0) is everything else. A new tool is a module
  in `sources`, and a new channel is a `Channel` in `channels`: nothing outside
  that folder should know how a channel works.
- A source can have an area of its own in the pages: what it answers is a module
  in `modules`, and what it shows is in `web/src/routes` and in the list of
  `web/src/lib/modules.ts`. The general lists leave out what it sends.
- Examples and tests use invented names and `example.com`.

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
```

- `crates/alertfold-sdk` (Apache-2.0) is the event format and the client. It
  never depends on the server, or on anything copyleft.
- `crates/alertfold-server` (AGPL-3.0) is everything else. A new tool is a module
  in `sources`, and a new channel is a `Channel` in `channels`: nothing outside
  that folder should know how a channel works.
- Examples and tests use invented names and `example.com`.

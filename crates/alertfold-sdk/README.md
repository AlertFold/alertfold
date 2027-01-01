# alertfold-sdk

Event types and a small client for sending alerts to [Alertfold](https://github.com/AlertFold/alertfold).

```rust,no_run
use alertfold_sdk::{Client, Details, Event, Nature, Severity};

# async fn run() -> Result<(), alertfold_sdk::ClientError> {
let alertfold = Client::new("https://alerts.example.com", "the-source-token");

let details = Details::new("backup/db-1", Nature::Task, Severity::Critical, "Backup failed")
    .summary("pg_dump exited with status 1")
    .service("db-1");
alertfold.send(&Event::Firing(details)).await?;

// Later, with the same key:
alertfold.send(&Event::resolved("backup/db-1")).await?;
# Ok(())
# }
```

If several copies of a program report the same problems, give each one a name with
`Client::new(…).copy("app-1")`: an alert is then resolved once all of them say so.

To send to the path of one source, `/api/v1/sources/{name}/events`, add its name in the
server's configuration with `Client::new(…).source("backups")?`. You need it if the server
has `per_source_only = true`. The server must be newer than 0.0.4.

If Alertfold can't be reached or can't take the events at that moment, such as during an
update, `send` tries again up to 5 times. It waits about half a minute in total between them,
and each try can take 15 seconds more, so it can take two minutes to fail if nothing answers.
Change it with `Client::new(…).retries(2)`, or use `0` to try only once.

Wait for each `send` to finish before you send the next event with the same key, or they can
arrive in the wrong order. Don't put the start and the end of the same problem in one
`send_all`: if it has to be repeated, the problem can be recorded twice.

Without the `client` feature the crate is only the types.

Licensed under Apache-2.0, unlike the server (AGPL-3.0), so a plugin that uses
it can have any license.

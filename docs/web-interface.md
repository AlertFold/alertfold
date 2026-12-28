# Web interface

The dashboard shows open alerts, a timeline of recent ones and the health of your sources
and destinations. You can acknowledge or silence an open alert there or on its own page. In
a list of alerts, press `J` and `K` to go to the next and the previous one.

The theme and the language follow your browser. To use others, press the buttons at the end
of the bar, which is at the side on wide screens and at the top on the rest: your browser
remembers them.

The list at `/alerts` can be filtered by status, category, severity and source. Filters
are kept in the URL, so you can bookmark a view such as `/alerts?nature=security`.

The page of an alert also lists the [related ones](sources.md#related-alerts), whichever tool
sent them.

## Linking messages to alerts

Set `url` in `[web]` to the public address of Alertfold, and every message will include a
link to its alert:

```toml
[web]
url = "https://alerts.example.com"
```

## Playground

Use `/playground` to preview a message template as you write it and to send a test
message to any destination.

- Edit the template in the **Visual** or **Code** tab. Some templates, such as those with
  conditional HTML tags, can only be edited as code.
- Under **Values**, pick a sample or a real alert and change its fields to see how the
  message handles long titles or missing values. This doesn't modify the alert.
- The playground doesn't save anything. When you are done, copy the result from the
  **Configuration** tab into `alertfold.toml`.

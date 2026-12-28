//! What a message says. Anybody can write their own, so nothing that is wrong
//! with one may stop an alert: see `Telegram::say`.

use std::fmt;

use alertfold_sdk::Link;
use minijinja::{
    AutoEscape, Environment, Error, ErrorKind, Output, State, UndefinedBehavior, Value,
    value::Serde,
};
use serde::{Deserialize, Serialize};

use crate::{
    incident::{Group, Incident, Status},
    web,
};

/// The one there is without any in the configuration, and what the playground
/// starts with.
pub const STANDARD: &str = r#"{{ icon }} <b>{{ title }}</b>
{%- if continuation %}
{{ continuation }}
{%- endif %}
{%- if duration %}
Resolved after {{ duration }}
{%- endif %}
{%- if quiet %}
Closed: no news of it for {{ quiet }}
{%- endif %}
{%- if recurrence %}
🔁 {{ recurrence }}
{%- endif %}
{%- if still_open %}
⏰ {{ still_open }}
{%- endif %}
{%- if summary %}
{{ summary }}
{%- endif %}
<i>{% if service %}{{ service }} · {% endif %}{{ source }}</i>
{%- if links %}
{% for link in links %}{% if not loop.first %} · {% endif %}<a href="{{ link.url }}">{{ link.title }}</a>{% endfor %}
{%- endif %}"#;

/// The one for several alerts.
pub const STANDARD_GROUP: &str = r#"{{ icon }} <b>{{ title }}: {{ state }}</b>
{%- for alert in alerts %}
{{ alert.icon }} {% if alert.url %}<a href="{{ alert.url }}">{{ alert.title }}</a>{% else %}{{ alert.title }}{% endif %}
{%- if alert.service %} · {{ alert.service }}{% endif %}
{%- if alert.recurrence %} 🔁 {{ alert.recurrence }}{% endif %}
{%- if alert.still_open %} ⏰ {{ alert.still_open }}{% endif %}
{%- if alert.acknowledged_by %} ✋ {{ alert.acknowledged_by }}{% endif %}
{%- if alert.silenced %} 🔕{% endif %}
{%- endfor %}
{%- if more %}
and {{ more }} more
{%- endif %}"#;

/// Telegram counts after reading the HTML, in UTF-16.
const MAX_MESSAGE: usize = 4_096;
/// Leaves room for the rest.
const MAX_SUMMARY: usize = 2_500;
const MAX_LINKS: usize = 4_000;
/// When there are several.
const MAX_SHORT_SUMMARY: usize = 200;
/// Steps, so that no template can go on for ever.
const FUEL: u64 = 20_000;
const NAME: &str = "message";

#[derive(Clone, Deserialize)]
#[serde(try_from = "String")]
pub struct Template {
    source: String,
    environment: Environment<'static>,
}

impl fmt::Debug for Template {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Template(..)")
    }
}

/// What a template can use.
#[derive(Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
pub struct Variables<'a> {
    #[serde(flatten)]
    incident: &'a Incident,
    icon: &'static str,
    /// How long it lasted, once resolved.
    duration: Option<String>,
    /// How long without news of it, if that is why it was closed.
    quiet: Option<String>,
    /// Which time in a row it is, if it keeps coming back.
    recurrence: Option<String>,
    /// How long it has been open, if the message is a reminder.
    still_open: Option<String>,
    /// How it came back, if it did after it ended.
    continuation: Option<String>,
}

impl<'a> Variables<'a> {
    fn new(incident: &'a Incident) -> Self {
        Self {
            icon: incident.icon(),
            duration: incident.duration(),
            quiet: incident.quiet(),
            recurrence: incident.recurrence(),
            still_open: incident.still_open(),
            continuation: incident.continuation(),
            incident,
        }
    }
}

/// A template for several alerts.
#[derive(Debug, Clone, Deserialize)]
#[serde(try_from = "String")]
pub struct GroupTemplate(Template);

/// What the template of several alerts can use.
#[derive(Serialize)]
struct GroupVariables<'a> {
    icon: &'static str,
    nature: &'static str,
    /// The nature as it is read, such as "Outages".
    title: &'static str,
    state: String,
    total: usize,
    open: usize,
    resolved: usize,
    alerts: Vec<Listed<'a>>,
    /// How many are not in `alerts`.
    more: usize,
}

const GROUP_VARIABLES: [&str; 9] = [
    "alerts", "icon", "more", "nature", "open", "resolved", "state", "title", "total",
];

#[derive(Serialize)]
struct Listed<'a> {
    #[serde(flatten)]
    variables: Variables<'a>,
    url: Option<String>,
}

/// What each variable is worth for this alert.
pub fn values(incident: &Incident) -> serde_json::Value {
    serde_json::to_value(Variables::new(incident)).unwrap_or_default()
}

pub const VARIABLES: [&str; 26] = [
    "about",
    "acknowledged_by",
    "continuation",
    "count",
    "duration",
    "episode",
    "first_seen",
    "icon",
    "id",
    "labels",
    "last_seen",
    "links",
    "nature",
    "quiet",
    "recurrence",
    "recurring_since",
    "resolved_at",
    "returned_as",
    "service",
    "severity",
    "silenced",
    "source",
    "status",
    "still_open",
    "summary",
    "title",
];

impl TryFrom<String> for Template {
    type Error = String;

    fn try_from(source: String) -> Result<Self, String> {
        Self::new(source, &VARIABLES)
    }
}

impl TryFrom<String> for GroupTemplate {
    type Error = String;

    fn try_from(source: String) -> Result<Self, String> {
        Template::new(source, &GROUP_VARIABLES).map(Self)
    }
}

impl Template {
    fn new(source: String, variables: &[&str]) -> Result<Self, String> {
        let mut environment = Environment::new();
        environment.set_auto_escape_callback(|_| AutoEscape::Html);
        environment.set_formatter(write);
        // A label that an alert does not have is empty.
        environment.set_undefined_behavior(UndefinedBehavior::Lenient);
        environment.set_fuel(Some(FUEL));
        environment
            .add_template_owned(NAME, source.clone())
            .map_err(|error| explain(&error))?;
        let unknown = environment
            .get_template(NAME)
            .map_err(|error| explain(&error))?
            .undeclared_variables(false)
            .into_iter()
            .filter(|name| {
                !variables.contains(&name.as_str())
                    && !environment.globals().any(|(global, _)| global == name)
            })
            .min();
        match unknown {
            Some(name) => Err(format!(
                "there is no variable called {name:?}: there are {}",
                variables.join(", ")
            )),
            None => Ok(Self {
                source,
                environment,
            }),
        }
    }

    pub fn source(&self) -> &str {
        &self.source
    }

    /// A message that Telegram should take, or what is wrong with it.
    pub fn render(&self, incident: &Incident) -> Result<String, String> {
        let mut short = incident.clone();
        short.summary = shorten(incident.summary.trim(), MAX_SUMMARY);
        // They can be long, and add little.
        let length = |link: &Link| link.url.len() + link.title.len();
        if short.links.iter().map(length).sum::<usize>() > MAX_LINKS {
            short.links.clear();
        }
        self.draw(&Variables::new(&short))
    }

    fn draw(&self, variables: &impl Serialize) -> Result<String, String> {
        let text = self
            .environment
            .get_template(NAME)
            .and_then(|template| template.render(Value::from(Serde(variables))))
            .map_err(|error| explain(&error))?;
        let text = text.trim();
        check(text)?;
        Ok(text.to_owned())
    }
}

impl GroupTemplate {
    /// Names as many alerts as fit, up to those it is told to.
    pub fn render(&self, group: &Group) -> Result<String, String> {
        let short: Vec<Incident> = group
            .listed()
            .into_iter()
            .map(|incident| Incident {
                summary: shorten(incident.summary.trim(), MAX_SHORT_SUMMARY),
                ..incident.clone()
            })
            .collect();
        let mut named = short.len();
        loop {
            let alerts = short.iter().take(named).map(|incident| Listed {
                variables: Variables::new(incident),
                url: group.url(incident),
            });
            let drawn = self.0.draw(&GroupVariables {
                icon: group_icon(group),
                nature: group.nature.as_str(),
                title: web::title(group.nature),
                state: group.state(),
                total: group.incidents.len(),
                open: group.count(Status::Open),
                resolved: group.resolved(),
                alerts: alerts.collect(),
                more: group.incidents.len() - named,
            });
            // It may be because there are too many.
            if drawn.is_ok() || named <= 1 {
                return drawn;
            }
            named = named * 2 / 3;
        }
    }
}

/// Never fails, whatever the group.
#[hotpath::measure]
pub fn standard_group(group: &Group) -> String {
    GroupTemplate::try_from(STANDARD_GROUP.to_owned())
        .and_then(|template| template.render(group))
        .unwrap_or_else(|_| {
            let title = web::title(group.nature);
            format!("{} <b>{title}: {}</b>", group_icon(group), group.state())
        })
}

/// The one of what matters most.
fn group_icon(group: &Group) -> &'static str {
    group.incidents.first().map_or("", Incident::icon)
}

/// Never fails, whatever the incident.
#[hotpath::measure]
pub fn standard(incident: &Incident) -> String {
    Template::try_from(STANDARD.to_owned())
        .and_then(|template| template.render(incident))
        .unwrap_or_else(|_| {
            let title: String = incident.title.chars().take(MAX_SUMMARY).collect();
            format!("{} <b>{}</b>", incident.icon(), escape(&title))
        })
}

fn shorten(summary: &str, most: usize) -> String {
    match summary.char_indices().nth(most) {
        Some((end, _)) => format!("{}…", &summary[..end]),
        None => summary.to_owned(),
    }
}

/// Writes a value of the alert, which must not be read as HTML.
fn write(out: &mut Output<'_>, _: &mut State<'_, '_>, value: &Value) -> Result<(), Error> {
    if value.is_none() || value.is_undefined() {
        return Ok(());
    }
    let text = value.to_string();
    let text = if value.is_safe() { text } else { escape(&text) };
    out.write_str(&text)
        .map_err(|_| Error::from(ErrorKind::WriteFailure))
}

pub fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn explain(error: &Error) -> String {
    if error.kind() == ErrorKind::OutOfFuel {
        return "it does too much for a message".to_owned();
    }
    let line = error.line().map(|line| format!("line {line}: "));
    format!("{}{error}", line.unwrap_or_default())
        .replace(&format!(" (in {NAME}:{})", error.line().unwrap_or(0)), "")
}

/// The HTML that Telegram reads: https://core.telegram.org/bots/api#html-style
fn check(text: &str) -> Result<(), String> {
    let mut open: Vec<&str> = Vec::new();
    let mut visible = String::new();
    let mut rest = text;
    while let Some(start) = rest.find('<') {
        visible += &rest[..start];
        let inside = &rest[start + 1..];
        let end = inside
            .find('>')
            .ok_or("a < has no >: write it as &lt; if it is not a tag")?;
        let tag = &inside[..end];
        rest = &inside[end + 1..];
        if let Some(name) = tag.strip_prefix('/') {
            match open.pop() {
                Some(last) if last == name => continue,
                Some(last) => return Err(format!("</{name}> comes before </{last}>")),
                None => return Err(format!("</{name}> closes nothing")),
            }
        }
        let (name, attribute) = tag.split_once(' ').unwrap_or((tag, ""));
        if !allowed(name, attribute.trim()) {
            return Err(format!("Telegram does not take <{tag}>"));
        }
        open.push(name);
    }
    visible += rest;
    if let Some(name) = open.pop() {
        return Err(format!("<{name}> is not closed"));
    }
    let visible = ["&lt;", "&gt;", "&quot;", "&amp;"]
        .iter()
        .fold(visible, |text, entity| text.replace(entity, "&"));
    if visible.trim().is_empty() {
        return Err("the message is empty".to_owned());
    }
    match visible.encode_utf16().count() {
        length if length > MAX_MESSAGE => Err(format!(
            "the message has {length} characters, and Telegram takes {MAX_MESSAGE}"
        )),
        _ => Ok(()),
    }
}

fn allowed(tag: &str, attribute: &str) -> bool {
    let value = |name: &str| {
        attribute
            .strip_prefix(name)
            .and_then(|rest| rest.strip_prefix("=\""))
            .and_then(|rest| rest.strip_suffix('"'))
            .filter(|value| !value.contains('"'))
    };
    match tag {
        "b" | "strong" | "i" | "em" | "u" | "ins" | "s" | "strike" | "del" | "tg-spoiler"
        | "pre" => attribute.is_empty(),
        "code" => attribute.is_empty() || value("class").is_some(),
        "blockquote" => attribute.is_empty() || attribute == "expandable",
        "span" => value("class") == Some("tg-spoiler"),
        "tg-emoji" => value("emoji-id").is_some(),
        "a" => value("href").is_some(),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use alertfold_sdk::{Nature, Severity};
    use jiff::Timestamp;

    use super::*;

    fn incident() -> Incident {
        Incident {
            id: 1,
            source: "gatus".into(),
            status: Status::Open,
            nature: Nature::Outage,
            severity: Severity::Critical,
            title: "Shop <1> is failing".into(),
            summary: "a & b".into(),
            service: Some("shop".into()),
            labels: BTreeMap::from([("team".into(), "<ops>".into())]),
            links: vec![Link {
                title: "Go".into(),
                url: "https://example.com/?a=1&b=2".into(),
            }],
            about: Vec::new(),
            count: 2,
            episode: 1,
            reminder: None,
            recurring_since: Timestamp::UNIX_EPOCH,
            returned_as: None,
            first_seen: Timestamp::UNIX_EPOCH,
            last_seen: Timestamp::UNIX_EPOCH,
            resolved_at: None,
            acknowledged_by: None,
            silenced: None,
        }
    }

    #[test]
    fn says_that_it_keeps_coming_back() {
        let again = Incident {
            episode: 3,
            first_seen: Timestamp::from_second(1_200).unwrap(),
            ..incident()
        };
        assert!(standard(&again).contains("\n🔁 3rd time in 20m\n"));
        assert!(!standard(&incident()).contains("🔁"));
        let mut lasts = incident();
        assert!(!standard(&lasts).contains("⏰"));
        lasts.reminder = lasts
            .first_seen
            .checked_add(jiff::SignedDuration::from_hours(4))
            .ok();
        assert!(standard(&lasts).contains("\n⏰ Still open after 4h 0m\n"));
        let group = Group {
            id: 1,
            nature: again.nature,
            incidents: vec![again, incident()],
            news: Severity::Warning,
            list: 5,
            page: None,
        };
        assert_eq!(
            standard_group(&group).matches("🔁 3rd time in 20m").count(),
            1
        );
    }

    fn render(source: &str) -> Result<String, String> {
        Template::try_from(source.to_owned())?.render(&incident())
    }

    #[test]
    fn the_standard_one_is_escaped_and_fits() {
        assert_eq!(
            standard(&incident()),
            "🔴 <b>Shop &lt;1&gt; is failing</b>\na &amp; b\n<i>shop · gatus</i>\n\
             <a href=\"https://example.com/?a=1&amp;b=2\">Go</a>"
        );
        let resolved = Incident {
            status: Status::Resolved,
            last_seen: Timestamp::from_second(90).unwrap(),
            resolved_at: Some(Timestamp::from_second(90).unwrap()),
            summary: "é".repeat(8_000),
            service: None,
            links: vec![
                Link {
                    title: "Go".into(),
                    url: "u".repeat(5_000),
                };
                2
            ],
            ..incident()
        };
        let text = standard(&resolved);
        assert!(text.starts_with("✅ <b>Shop &lt;1&gt; is failing</b>\nResolved after 1m\né"));
        assert!(text.ends_with("é…\n<i>gatus</i>"));

        let quiet = Incident {
            last_seen: Timestamp::UNIX_EPOCH,
            ..resolved
        };
        let text = standard(&quiet);
        assert!(
            text.starts_with(
                "⚪ <b>Shop &lt;1&gt; is failing</b>\nClosed: no news of it for 1m\né"
            )
        );
    }

    #[test]
    fn uses_what_the_alert_has() {
        for (source, expected) in [
            (
                "{{ severity }} {{ nature }} {{ status }}",
                "critical outage open",
            ),
            ("{{ labels.team }}{{ labels.other }}", "&lt;ops&gt;"),
            ("{{ count }}{{ duration }}", "2"),
            (
                "{% if severity == 'critical' %}<u>now</u>{% endif %}",
                "<u>now</u>",
            ),
            ("{{ title | upper }}", "SHOP &lt;1&gt; IS FAILING"),
            (
                "<span class=\"tg-spoiler\">x</span>",
                "<span class=\"tg-spoiler\">x</span>",
            ),
        ] {
            assert_eq!(render(source).as_deref(), Ok(expected), "{source}");
        }
    }

    #[test]
    fn says_what_is_wrong() {
        for (source, expected) in [
            ("{{ titel }}", "no variable called \"titel\""),
            ("a\n{% if title %}", "line 2"),
            ("<div>x</div>", "does not take <div>"),
            ("<a href=\"x\" onclick=\"y\">x</a>", "does not take"),
            ("<b>x", "<b> is not closed"),
            ("<b><i>x</b></i>", "</b> comes before </i>"),
            ("x</b>", "closes nothing"),
            ("1 < 2", "has no >"),
            ("{{ duration }}", "is empty"),
            ("{{ 'x' * 2000000000 }}", "too much"),
            (
                "{% for i in range(500) %}0123456789{% endfor %}",
                "5000 characters",
            ),
            (
                "{% for i in range(9999) %}{% for j in range(9999) %}{% endfor %}{% endfor %}",
                "too much",
            ),
        ] {
            let error = render(source).unwrap_err();
            assert!(error.contains(expected), "{source}\n{error}");
        }
    }

    #[test]
    fn the_list_of_variables_is_complete() {
        let json = values(&incident());
        let names: BTreeSet<_> = json
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(names, BTreeSet::from(VARIABLES));
    }

    fn group(count: usize) -> Group {
        let incidents = (0..count).map(|id| Incident {
            id: id as i64,
            ..incident()
        });
        Group {
            id: 1,
            nature: Nature::Outage,
            incidents: incidents.collect(),
            news: Severity::Critical,
            list: 2,
            page: Some("https://alerts.example.com/".into()),
        }
    }

    #[test]
    fn the_standard_group_names_some_and_counts_the_rest() {
        let mut group = group(4);
        group.incidents[1].acknowledged_by = Some("<Mira>".into());
        group.incidents[1].service = None;
        group.incidents[3].status = Status::Resolved;
        assert_eq!(
            standard_group(&group),
            "🔴 <b>Outages: 3 open, 1 resolved</b>\n\
             🔴 <a href=\"https://alerts.example.com/alerts/0\">Shop &lt;1&gt; is failing</a> · shop\n\
             🔴 <a href=\"https://alerts.example.com/alerts/1\">Shop &lt;1&gt; is failing</a> ✋ &lt;Mira&gt;\n\
             and 2 more"
        );
    }

    #[test]
    fn a_long_group_names_the_ones_that_fit() {
        let mut group = group(50);
        group.list = 50;
        for incident in &mut group.incidents {
            incident.title = "é".repeat(300);
        }
        let text = standard_group(&group);
        assert!(text.contains("éé") && text.contains(" more"), "{text}");
    }

    #[test]
    fn a_group_template_has_its_own_variables() {
        let render = |source: &str| {
            GroupTemplate::try_from(source.to_owned()).and_then(|t| t.render(&group(3)))
        };
        let source = "{{ open }}/{{ total }} {{ nature }}\
                      {% for alert in alerts %} {{ alert.labels.team }}{% endfor %} +{{ more }}";
        assert_eq!(
            render(source).unwrap(),
            "3/3 outage &lt;ops&gt; &lt;ops&gt; +1"
        );
        let error = render("{{ summary }}").unwrap_err();
        assert!(error.contains("there are alerts, icon"), "{error}");
    }
}

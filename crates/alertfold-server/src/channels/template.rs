//! What a message says. Anybody can write their own, so nothing that is wrong
//! with one may stop an alert: it goes with the standard one, see [`Templates`].

use std::{
    collections::BTreeMap,
    fmt,
    sync::{Arc, Mutex, PoisonError},
};

use alertfold_sdk::{Link, Nature, Severity};
use jiff::{SignedDuration, Timestamp};
use minijinja::{
    AutoEscape, Environment, Error, ErrorKind, Output, State, UndefinedBehavior, Value, context,
    filters,
    machinery::{Token, tokenize},
    syntax::SyntaxConfig,
    value::{Enumerator, Object, Rest, Serde, ValueKind},
};
use serde::{Deserialize, Serialize};
use tracing::warn;

use super::markup::{Node, Rules, escape, is_blank, plain};
use crate::{
    incident::{Group, Incident, Silence, Status},
    web,
};

/// Many are more than what a message takes, and they add little.
const MAX_LINKS: usize = 4_000;
/// When there are several.
const MAX_SHORT_SUMMARY: usize = 200;
/// It is not cut to less.
const LEAST_SUMMARY: usize = 100;
/// Of the message that is left when nothing else can be made.
const MAX_BARE_TITLE: usize = 200;
/// Steps, so that no template can go on for ever. What it writes counts too, and an
/// email can have all of a long alert.
const FUEL: u64 = 500_000;
const NAME: &str = "message";
/// "Jan 2, 15:04 UTC".
const TIME: &str = "%b %-d, %H:%M UTC";

/// What the messages of a channel are like.
pub struct Dialect {
    pub rules: Rules,
    /// Its name in the configuration, inside the table of the channel.
    pub key: &'static str,
    /// The table of the channel.
    pub table: &'static str,
    pub format: Format,
    /// The first line has a place of its own.
    pub titled: bool,
    pub standard: &'static str,
    /// Empty if it has no groups.
    pub standard_group: &'static str,
    /// To how many characters a summary is cut. Less if the rest needs the room.
    pub summary: usize,
    /// Whether the channel would take it.
    pub check: fn(&Drawn) -> Result<(), Wrong>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(rename_all = "lowercase")]
pub enum Format {
    /// A few tags, and each line is a line.
    Message,
    /// HTML with more tags, that can have style.
    Email,
    Json,
}

/// A message, still without what is of its channel.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Drawn {
    /// As HTML, or empty if the channel has none.
    pub title: String,
    /// As HTML or JSON.
    pub text: String,
    pub title_nodes: Vec<Node>,
    pub text_nodes: Vec<Node>,
}

impl Drawn {
    /// Its text without format, for a channel that always has to have one.
    pub fn body(&self) -> String {
        let nodes = match is_blank(&self.text_nodes) {
            true => &self.title_nodes,
            false => &self.text_nodes,
        };
        plain(nodes)
    }
}

/// Why a message cannot be sent.
#[derive(Debug, PartialEq)]
pub enum Wrong {
    /// It may be right with less in it.
    TooLong(String),
    /// It may be what is wanted for other alerts.
    Empty,
    Other(String),
}

impl From<String> for Wrong {
    fn from(why: String) -> Self {
        Self::Other(why)
    }
}

impl From<&str> for Wrong {
    fn from(why: &str) -> Self {
        Self::Other(why.to_owned())
    }
}

impl From<Wrong> for String {
    fn from(wrong: Wrong) -> Self {
        match wrong {
            Wrong::TooLong(why) | Wrong::Other(why) => why,
            Wrong::Empty => "the message is empty".to_owned(),
        }
    }
}

impl Wrong {
    pub fn too_long(length: usize, most: usize, who: &str) -> Self {
        Self::TooLong(format!(
            "the message has {length} characters, and {who} takes {most}"
        ))
    }
}

#[derive(Clone, Deserialize)]
#[serde(try_from = "String")]
pub struct Template {
    source: String,
    environment: Environment<'static>,
    /// See [`grows`].
    grows: bool,
}

/// A template that makes JSON: each value is written as JSON too, with its quotes.
#[derive(Debug, Clone, Deserialize)]
#[serde(try_from = "String")]
pub struct JsonTemplate(pub Template);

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
    /// How it is in words, such as "🔴 Critical" or "✅ Resolved after 5m".
    state: String,
    /// Such as "#cf222e".
    color: String,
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
            state: incident.state(),
            color: hex(incident.color()),
            duration: incident.duration(),
            quiet: incident.quiet(),
            recurrence: incident.recurrence(),
            still_open: incident.still_open(),
            continuation: incident.continuation(),
            incident,
        }
    }
}

fn hex(color: u32) -> String {
    format!("#{color:06x}")
}

/// A template for several alerts.
#[derive(Debug, Clone, Deserialize)]
#[serde(try_from = "String")]
pub struct GroupTemplate(Template);

/// What the template of several alerts can use.
#[derive(Serialize)]
struct GroupVariables<'a> {
    icon: &'static str,
    /// The one of what matters most.
    color: String,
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
    /// The address of Alertfold, if it is known.
    page: Option<&'a str>,
}

const GROUP_VARIABLES: [&str; 11] = [
    "alerts", "color", "icon", "more", "nature", "open", "page", "resolved", "state", "title",
    "total",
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

pub const VARIABLES: [&str; 28] = [
    "about",
    "acknowledged_by",
    "color",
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
    "state",
    "status",
    "still_open",
    "summary",
    "title",
];

impl TryFrom<String> for Template {
    type Error = String;

    fn try_from(source: String) -> Result<Self, String> {
        Self::new(source, &VARIABLES, Format::Message)
    }
}

impl TryFrom<String> for JsonTemplate {
    type Error = String;

    fn try_from(source: String) -> Result<Self, String> {
        Template::new(source, &VARIABLES, Format::Json).map(Self)
    }
}

impl TryFrom<String> for GroupTemplate {
    type Error = String;

    fn try_from(source: String) -> Result<Self, String> {
        Template::new(source, &GROUP_VARIABLES, Format::Message).map(Self)
    }
}

impl Template {
    fn new(source: String, variables: &[&str], format: Format) -> Result<Self, String> {
        let mut environment = Environment::new();
        environment.set_auto_escape_callback(|_| AutoEscape::Html);
        environment.set_formatter(match format {
            Format::Json => write_json,
            Format::Message | Format::Email => write,
        });
        environment.add_filter("time", time);
        environment.add_filter("default", default);
        environment.add_filter("d", default);
        // See [`grows`]: these do it too.
        for filter in ["batch", "chain", "groupby", "slice", "zip"] {
            environment.remove_filter(filter);
        }
        for function in ["dict", "namespace"] {
            environment.remove_global(function);
        }
        // What an alert does not have is empty, such as the address of its first link.
        environment.set_undefined_behavior(UndefinedBehavior::Chainable);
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
                grows: grows(&source),
                source,
                environment,
            }),
        }
    }

    /// A message that the channel should take, or what is wrong with it. If it is
    /// too long, with less of what the alert says.
    fn render(&self, dialect: &Dialect, incident: &Incident) -> Result<Drawn, Wrong> {
        if dialect.format == Format::Json {
            return self.draw(dialect, &Variables::new(incident));
        }
        let mut short = incident.clone();
        short.summary = shorten(incident.summary.trim(), dialect.summary);
        if dialect.titled {
            short.title = one_line(&incident.title);
        }
        let length = |link: &Link| link.url.len() + link.title.len();
        // The last one is the page of the alert, which matters most.
        while dialect.format == Format::Message
            && short.links.iter().map(length).sum::<usize>() > MAX_LINKS
        {
            short.links.remove(0);
        }
        loop {
            match self.draw(dialect, &Variables::new(&short)) {
                Err(Wrong::TooLong(_)) if shrink(&mut short) => {}
                result => return result,
            }
        }
    }

    fn draw(&self, dialect: &Dialect, variables: &impl Serialize) -> Result<Drawn, Wrong> {
        dialect.read(&self.write(variables)?)
    }

    /// Only what the template writes, for the text of an email.
    pub fn write_one(&self, incident: &Incident) -> Result<String, String> {
        self.write(&Variables::new(incident))
    }

    /// A name inside a value that no alert has, such as `link.address`. For a message
    /// it is empty, so nobody would know.
    fn typo(&self, full: &Incident) -> Option<String> {
        self.typo_in(&Variables::new(full))
    }

    fn typo_in(&self, variables: &impl Serialize) -> Option<String> {
        if self.grows {
            return None;
        }
        let any = |alert: Value| context! { labels => Value::from_object(AnyLabel), ..alert };
        let all = Value::from(Serde(variables));
        let all = match all.get_attr("alerts") {
            Ok(alerts) if !alerts.is_undefined() => {
                let alerts: Vec<Value> = alerts.try_iter().ok()?.map(any).collect();
                context! { alerts => alerts, ..all }
            }
            _ => any(all),
        };
        let mut environment = self.environment.clone();
        environment.set_undefined_behavior(UndefinedBehavior::SemiStrict);
        let error = environment.get_template(NAME).ok()?.render(all).err()?;
        let line = error.line().map(|line| format!("line {line}: "));
        (error.kind() == ErrorKind::UndefinedError).then(|| {
            format!(
                "{}it uses something that no alert has",
                line.unwrap_or_default()
            )
        })
    }

    fn write(&self, variables: &impl Serialize) -> Result<String, String> {
        if self.grows {
            return Err("it makes too many lists: to join texts, use ~".to_owned());
        }
        self.environment
            .get_template(NAME)
            .and_then(|template| template.render(Value::from(Serde(variables))))
            .map_err(|error| explain(&error))
    }
}

/// Takes away some of what matters less. Says no if there is nothing left to take.
fn shrink(incident: &mut Incident) -> bool {
    let length = incident.summary.chars().count();
    if incident.links.len() > 1 {
        incident.links.remove(0);
    } else if length > LEAST_SUMMARY {
        incident.summary = shorten(&incident.summary, length / 2);
    } else if !incident.links.is_empty() {
        incident.links.clear();
    } else {
        return false;
    }
    true
}

impl GroupTemplate {
    /// Names as many alerts as fit, up to those it is told to.
    fn render(&self, dialect: &Dialect, group: &Group) -> Result<Drawn, Wrong> {
        with_alerts(group, |variables| self.0.draw(dialect, variables))
    }

    fn typo(&self, group: &Group) -> Option<String> {
        with_alerts(group, |variables| Ok(self.0.typo_in(variables)))
            .ok()
            .flatten()
    }

    /// The same, but only what the template writes.
    pub fn write(&self, group: &Group) -> Result<String, String> {
        Ok(with_alerts(group, |variables| {
            Ok(self.0.write(variables)?)
        })?)
    }
}

fn with_alerts<T>(
    group: &Group,
    draw: impl Fn(&GroupVariables<'_>) -> Result<T, Wrong>,
) -> Result<T, Wrong> {
    let short: Vec<Incident> = group
        .listed()
        .into_iter()
        .map(|incident| Incident {
            title: one_line(&incident.title),
            summary: shorten(incident.summary.trim(), MAX_SHORT_SUMMARY),
            ..incident.clone()
        })
        .collect();
    let worst = group.incidents.first();
    let mut named = short.len();
    loop {
        let alerts = short.iter().take(named).map(|incident| Listed {
            variables: Variables::new(incident),
            url: group.url(incident),
        });
        let drawn = draw(&GroupVariables {
            icon: worst.map_or("", Incident::icon),
            color: hex(worst.map_or(0, Incident::color)),
            nature: group.nature.as_str(),
            title: web::title(group.nature),
            state: group.state(),
            total: group.incidents.len(),
            open: group.count(Status::Open),
            resolved: group.resolved(),
            alerts: alerts.collect(),
            more: group.incidents.len() - named,
            page: group.page.as_deref(),
        });
        // It may be because there are too many.
        if drawn.is_ok() || named <= 1 {
            return drawn;
        }
        named = named * 2 / 3;
    }
}

impl Dialect {
    /// Reads what a template made.
    fn read(&self, written: &str) -> Result<Drawn, Wrong> {
        let written = written.trim();
        if self.format == Format::Json {
            // Read whole: with too many lists inside others, few could read it.
            serde_json::from_str::<serde_json::Value>(written)
                .map_err(|error| format!("it does not make valid JSON: {error}"))?;
            return Ok(Drawn {
                text: written.to_owned(),
                ..Drawn::default()
            });
        }
        let (title, text) = match self.titled {
            true => written.split_once('\n').unwrap_or((written, "")),
            false => ("", written),
        };
        let title = title.trim();
        let title_nodes = self
            .rules
            .parse(title)
            .map_err(|why| format!("in the first line, which is the title: {why}"))?;
        let mut text = text.trim().to_owned();
        let mut text_nodes = self.rules.parse(&text)?;
        if self.format == Format::Email && !has_blocks(&text_nodes) {
            // As it would be in any other message.
            text = text.replace('\n', "<br>\n");
            text_nodes = self.rules.parse(&text)?;
        }
        let drawn = Drawn {
            title: title.to_owned(),
            text,
            title_nodes,
            text_nodes,
        };
        if is_blank(&drawn.title_nodes) && is_blank(&drawn.text_nodes) {
            return Err(Wrong::Empty);
        }
        if self.titled && is_blank(&drawn.title_nodes) {
            return Err("the first line is the title, and it is empty".into());
        }
        (self.check)(&drawn)?;
        Ok(drawn)
    }

    /// Only which one it is, if not even the standard one can be used.
    fn bare(&self, incident: &Incident) -> Drawn {
        let title = shorten(&one_line(&incident.title), MAX_BARE_TITLE);
        let title = escape(&format!("{} {title}", incident.icon()));
        let source = escape(&incident.source);
        self.read(&format!("{title}\n{source}"))
            .unwrap_or_else(|_| Drawn {
                text: serde_json::to_string(incident).unwrap_or_default(),
                ..Drawn::default()
            })
    }
}

/// Of an email: with them, the lines of the template are not those of the message.
pub const BLOCKS: [&str; 14] = [
    "blockquote",
    "br",
    "div",
    "h1",
    "h2",
    "h3",
    "hr",
    "li",
    "ol",
    "p",
    "pre",
    "table",
    "tr",
    "ul",
];

fn has_blocks(nodes: &[Node]) -> bool {
    nodes.iter().any(|node| match node {
        Node::Text(_) => false,
        Node::Tag { name, inside, .. } => BLOCKS.contains(&name.as_str()) || has_blocks(inside),
    })
}

/// The templates of the configuration, for one alert and for several.
#[derive(Default)]
pub struct Own {
    pub template: Option<Template>,
    pub templates: BTreeMap<Nature, Template>,
    pub group_template: Option<GroupTemplate>,
    pub group_templates: BTreeMap<Nature, GroupTemplate>,
}

/// Which template, and the nature that it was used for.
type Key = (&'static str, Nature);

/// What the messages of a destination say.
pub struct Templates {
    dialect: &'static Dialect,
    destination: String,
    own: Own,
    standard: Option<Template>,
    standard_group: Option<GroupTemplate>,
    /// What is wrong with them whatever comes, since it started.
    known: Vec<(Key, String)>,
    /// Why the last message about a nature could not use its template.
    problems: Mutex<BTreeMap<Key, String>>,
}

/// What to send.
pub struct Told {
    pub message: Drawn,
    /// The standard one, if this one is made with a template of the configuration.
    instead: Option<(Key, Drawn)>,
}

impl Told {
    /// Without another one to send in its place.
    pub fn only(message: Drawn) -> Self {
        Self {
            message,
            instead: None,
        }
    }
}

impl Templates {
    /// Tries the templates, to know before there is an alert that one does not work.
    pub fn new(dialect: &'static Dialect, destination: &str, own: Own) -> Self {
        let made = Self {
            dialect,
            destination: destination.to_owned(),
            own,
            standard: dialect.template(dialect.standard).ok(),
            standard_group: GroupTemplate::try_from(dialect.standard_group.to_owned()).ok(),
            known: Vec::new(),
            problems: Mutex::default(),
        };
        let known = Nature::ALL.iter().flat_map(|&nature| made.try_out(nature));
        Self {
            known: known.collect(),
            ..made
        }
    }

    /// What is wrong with those of a nature.
    fn try_out(&self, nature: Nature) -> Vec<(Key, String)> {
        let mut problems = Vec::new();
        if let Some(own) = self.own(nature) {
            let results = samples(nature)
                .into_iter()
                .map(|(which, one)| (which, own.render(self.dialect, &one)));
            let why = own.typo(&full(nature)).or_else(|| worst(results.collect()));
            problems.extend(why.map(|why| ((self.dialect.key, nature), why)));
        }
        if let Some(own) = self.own_group(nature) {
            let group = |incidents: Vec<Incident>| Group {
                id: 1,
                nature,
                list: incidents.len(),
                incidents,
                news: Severity::Critical,
                page: Some("https://alerts.example.com".to_owned()),
            };
            let all = group(samples(nature).into_iter().map(|(_, one)| one).collect());
            let few = Group {
                list: 1,
                page: None,
                ..all.clone()
            };
            let why = own.typo(&group(vec![full(nature); 2])).or_else(|| {
                worst(vec![
                    ("several alerts", own.render(self.dialect, &all)),
                    ("more than it names", own.render(self.dialect, &few)),
                ])
            });
            problems.extend(why.map(|why| ((GROUP_KEY, nature), why)));
        }
        problems
    }

    pub fn dialect(&self) -> &'static Dialect {
        self.dialect
    }

    fn own(&self, nature: Nature) -> Option<&Template> {
        let own = self.own.templates.get(&nature);
        own.or(self.own.template.as_ref())
    }

    fn own_group(&self, nature: Nature) -> Option<&GroupTemplate> {
        let own = self.own.group_templates.get(&nature);
        own.or(self.own.group_template.as_ref())
    }

    /// The template of the messages about a nature.
    pub fn source(&self, nature: Nature) -> &str {
        self.own(nature)
            .map_or(self.dialect.standard, |own| &own.source)
    }

    /// Whether the messages about it are the standard ones.
    pub fn is_standard(&self, nature: Nature) -> bool {
        self.own(nature).is_none()
    }

    pub fn is_standard_group(&self, nature: Nature) -> bool {
        self.own_group(nature).is_none()
    }

    pub fn message(&self, incident: &Incident) -> Told {
        self.choose(
            (self.dialect.key, incident.nature),
            self.own(incident.nature)
                .map(|own| own.render(self.dialect, incident)),
            || self.standard(incident),
        )
    }

    pub fn group_message(&self, group: &Group) -> Told {
        self.choose(
            (GROUP_KEY, group.nature),
            self.own_group(group.nature)
                .map(|own| own.render(self.dialect, group)),
            || self.standard_group(group),
        )
    }

    /// Uses its own template, if there is one and it works.
    fn choose(
        &self,
        key: Key,
        own: Option<Result<Drawn, Wrong>>,
        standard: impl Fn() -> Drawn,
    ) -> Told {
        match own {
            Some(Ok(message)) => {
                self.blame(key, None);
                Told {
                    message,
                    instead: Some((key, standard())),
                }
            }
            own => {
                if let Some(Err(why)) = own {
                    self.blame(key, Some(why.into()));
                }
                Told::only(standard())
            }
        }
    }

    /// Never fails, whatever the incident.
    #[hotpath::measure]
    pub fn standard(&self, incident: &Incident) -> Drawn {
        self.standard
            .as_ref()
            .and_then(|standard| standard.render(self.dialect, incident).ok())
            .unwrap_or_else(|| self.dialect.bare(incident))
    }

    #[hotpath::measure]
    pub fn standard_group(&self, group: &Group) -> Drawn {
        self.standard_group
            .as_ref()
            .and_then(|standard| standard.render(self.dialect, group).ok())
            .or_else(|| group.incidents.first().map(|one| self.dialect.bare(one)))
            .unwrap_or_default()
    }

    /// What a message would say with another template, or with the one there is.
    pub fn preview(&self, incident: &Incident, template: Option<&str>) -> Result<Drawn, String> {
        match template {
            Some(source) => {
                let template = self.dialect.template(source)?;
                match template.typo(&full(incident.nature)) {
                    Some(typo) => Err(typo),
                    None => Ok(template.render(self.dialect, incident)?),
                }
            }
            None => match self.own(incident.nature) {
                Some(own) => Ok(own.render(self.dialect, incident)?),
                None => Ok(self.standard(incident)),
            },
        }
    }

    /// The channel did not take what a template made. Gives the standard message to
    /// send in its place, if it was not that one already: no alert is lost to a typo.
    pub fn refused<'a>(&self, told: &'a Told, why: &str) -> Option<&'a Drawn> {
        let (key, standard) = told.instead.as_ref()?;
        self.blame(*key, Some(why.to_owned()));
        Some(standard)
    }

    /// Writes down what is wrong with a template, if anything.
    fn blame(&self, key: Key, why: Option<String>) {
        let mut problems = self.problems.lock().unwrap_or_else(PoisonError::into_inner);
        match why {
            Some(why) => {
                let (name, nature) = key;
                warn!(destination = self.destination, %nature, "cannot use the {name}: {why}");
                problems.insert(key, why);
            }
            None => {
                problems.remove(&key);
            }
        }
    }

    /// The first of them.
    pub fn problem(&self) -> Option<String> {
        let problems = self.problems.lock().unwrap_or_else(PoisonError::into_inner);
        let known = self.known.first().map(|(key, why)| (key, why));
        let ((name, nature), why) = problems.first_key_value().or(known)?;
        Some(format!("cannot use the {name} for {nature}: {why}"))
    }
}

const GROUP_KEY: &str = "group_template";

impl Dialect {
    fn template(&self, source: &str) -> Result<Template, String> {
        Template::new(source.to_owned(), &VARIABLES, self.format)
    }
}

/// What is wrong in some of them, and in which. A message can be empty for some
/// alerts, but not for all.
fn worst(results: Vec<(&str, Result<Drawn, Wrong>)>) -> Option<String> {
    let count = results.len();
    let wrong: Vec<_> = results
        .into_iter()
        .filter_map(|(which, result)| Some((which, result.err()?)))
        .collect();
    let all = wrong.len() == count;
    let (which, why) = wrong
        .into_iter()
        .find(|(_, why)| all || !matches!(why, Wrong::Empty))?;
    let why = String::from(why);
    Some(if all {
        why
    } else {
        format!("with {which}: {why}")
    })
}

/// An alert with all that one can have.
fn full(nature: Nature) -> Incident {
    let one = Incident::example(nature, Severity::Critical);
    let link = Link {
        title: "Graph".to_owned(),
        url: "https://example.com".to_owned(),
    };
    Incident {
        links: vec![link; 10],
        about: one.about.iter().cycle().take(10).cloned().collect(),
        acknowledged_by: Some("Mira".to_owned()),
        silenced: Some(Silence {
            by: "Mira".to_owned(),
            until: Some(one.last_seen),
        }),
        resolved_at: Some(one.last_seen),
        returned_as: Some(Severity::Critical),
        ..one
    }
}

/// One for each way in which an alert can be, as a template can say something else in
/// each.
fn samples(nature: Nature) -> [(&'static str, Incident); 6] {
    let open = Incident {
        resolved_at: None,
        returned_as: None,
        ..full(nature)
    };
    let hour = SignedDuration::from_hours(1);
    let again = Incident {
        severity: Severity::Warning,
        episode: 3,
        recurring_since: open.first_seen.checked_sub(hour).unwrap_or(open.first_seen),
        reminder: open.first_seen.checked_add(hour).ok(),
        ..open.clone()
    };
    let over = Incident {
        status: Status::Resolved,
        resolved_at: Some(open.last_seen),
        ..open.clone()
    };
    let quiet = Incident {
        resolved_at: open.last_seen.checked_add(hour).ok(),
        ..over.clone()
    };
    let worse = Incident {
        severity: Severity::Warning,
        returned_as: Some(Severity::Critical),
        ..over.clone()
    };
    let bare = Incident {
        status: Status::Notice,
        summary: String::new(),
        service: None,
        labels: BTreeMap::new(),
        about: Vec::new(),
        ..Incident::example(nature, Severity::Info)
    };
    [
        ("an open alert", open),
        ("a reminder of one that keeps coming back", again),
        ("a resolved alert", over),
        ("one closed without news of it", quiet),
        ("one that came back worse", worse),
        ("one with only a title", bare),
    ]
}

/// The labels of an alert when a template is tried: any could be there.
#[derive(Debug)]
struct AnyLabel;

impl Object for AnyLabel {
    fn get_value(self: &Arc<Self>, _: &Value) -> Option<Value> {
        Some(Value::from("1"))
    }

    fn enumerate(self: &Arc<Self>) -> Enumerator {
        Enumerator::Str(&["team"])
    }
}

/// Whether it could make a list that has itself several times, again and again. That is
/// not counted as steps, and with some more it takes all the memory.
fn grows(source: &str) -> bool {
    let mut ways = 0;
    let mut repeats = false;
    // Each bracket that is open: whether it is a list, its commas, and whether it has
    // more than fixed values.
    let mut open: Vec<(bool, usize, bool)> = Vec::new();
    let mut after_value = false;
    let mut names_of_for = false;
    for token in tokenize(source, false, SyntaxConfig::default()) {
        // The template would not have been read.
        let Ok((token, _)) = token else { return true };
        let was_value = std::mem::replace(&mut after_value, false);
        match token {
            Token::BlockStart | Token::VariableStart => {
                open = vec![(true, 0, false)];
                names_of_for = false;
            }
            Token::Ident(name) => {
                repeats |= REPEATS.contains(&name);
                names_of_for |= name == "for";
                names_of_for &= name != "in";
                after_value = !WORDS.contains(&name);
                if let Some((_, _, values)) = open.last_mut() {
                    *values |= after_value && !["true", "false", "none"].contains(&name);
                }
            }
            Token::Plus => ways += 1,
            Token::Comma if !names_of_for => {
                if let Some((_, commas, _)) = open.last_mut() {
                    *commas += 1;
                }
            }
            Token::BracketOpen | Token::BraceOpen => open.push((!was_value, 1, false)),
            Token::ParenOpen => open.push((!was_value, 0, false)),
            Token::BracketClose
            | Token::BraceClose
            | Token::ParenClose
            | Token::BlockEnd
            | Token::VariableEnd => {
                after_value = true;
                if let Some((list, commas, values)) = open.pop() {
                    ways += if list && values { commas } else { 0 };
                    if let Some((_, _, around)) = open.last_mut() {
                        *around |= values;
                    }
                }
            }
            Token::Str(_)
            | Token::String(_)
            | Token::Int(_)
            | Token::Int128(_)
            | Token::Float(_) => after_value = true,
            _ => {}
        }
    }
    ways > MAX_WAYS || (ways > 0 && repeats)
}

const MAX_WAYS: usize = 16;
const REPEATS: [&str; 3] = ["macro", "call", "recursive"];
/// After these, a bracket starts a list.
const WORDS: [&str; 11] = [
    "in", "if", "elif", "else", "and", "or", "not", "is", "set", "with", "for",
];

/// As the one that there was, but it does not put a list in each place of another.
fn default(state: &State<'_, '_>, value: &Value, rest: Rest<Value>) -> Result<Value, Error> {
    let list = |value: &Value| {
        let kinds = [ValueKind::Seq, ValueKind::Map, ValueKind::Iterable];
        kinds.contains(&value.kind()) && value.len() != Some(0)
    };
    if rest.first().is_some_and(list) {
        let why = "the default value has to be a text or a number";
        return Err(Error::new(ErrorKind::InvalidOperation, why));
    }
    filters::default(state, value, rest)
}

fn shorten(summary: &str, most: usize) -> String {
    match summary.char_indices().nth(most) {
        Some((end, _)) => format!("{}…", &summary[..end]),
        None => summary.to_owned(),
    }
}

pub fn one_line(text: &str) -> String {
    let clean = |c: char| if c.is_control() { ' ' } else { c };
    let text: String = text.chars().map(clean).collect();
    text.split_whitespace().collect::<Vec<_>>().join(" ")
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

/// Writes a value of the alert as JSON, so nothing in it can end its text.
fn write_json(out: &mut Output<'_>, _: &mut State<'_, '_>, value: &Value) -> Result<(), Error> {
    let text = if value.is_undefined() {
        "null".to_owned()
    } else if value.is_safe() {
        value.to_string()
    } else {
        serde_json::to_string(value)
            .map_err(|error| Error::new(ErrorKind::BadSerialization, error.to_string()))?
    };
    out.write_str(&text)
        .map_err(|_| Error::from(ErrorKind::WriteFailure))
}

/// `first_seen|time` is "Jan 2, 15:04 UTC", and it can have a format of its own.
fn time(value: &Value, format: Option<String>) -> Result<String, Error> {
    let wrong = |why: String| Error::new(ErrorKind::InvalidOperation, why);
    if value.is_none() || value.is_undefined() {
        return Ok(String::new());
    }
    let text = value.to_string();
    let at: Timestamp = text
        .parse()
        .map_err(|_| wrong(format!("{text:?} is not a time")))?;
    let format = format.as_deref().unwrap_or(TIME);
    jiff::fmt::strtime::format(format, at).map_err(|error| wrong(error.to_string()))
}

fn explain(error: &Error) -> String {
    if error.kind() == ErrorKind::OutOfFuel {
        return "it does too much for a message".to_owned();
    }
    let line = error.line().map(|line| format!("line {line}: "));
    format!("{}{error}", line.unwrap_or_default())
        .replace(&format!(" (in {NAME}:{})", error.line().unwrap_or(0)), "")
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use alertfold_sdk::{Nature, Severity};
    use jiff::Timestamp;

    use super::*;
    use crate::channels::{discord, gotify, ntfy, slack, telegram, webhook};

    const TELEGRAM: &Dialect = &telegram::DIALECT;

    fn templates(dialect: &'static Dialect) -> Templates {
        Templates::new(dialect, "a", Own::default())
    }

    fn standard(incident: &Incident) -> String {
        templates(TELEGRAM).standard(incident).text
    }

    fn standard_group(group: &Group) -> String {
        templates(TELEGRAM).standard_group(group).text
    }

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

    fn render_in(dialect: &Dialect, source: &str) -> Result<Drawn, String> {
        Ok(dialect.template(source)?.render(dialect, &incident())?)
    }

    fn render(source: &str) -> Result<String, String> {
        render_in(TELEGRAM, source).map(|drawn| drawn.text)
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
            GroupTemplate::try_from(source.to_owned())
                .and_then(|t| Ok(t.render(TELEGRAM, &group(3))?))
                .map(|drawn| drawn.text)
        };
        let source = "{{ open }}/{{ total }} {{ nature }}\
                      {% for alert in alerts %} {{ alert.labels.team }}{% endfor %} +{{ more }}";
        assert_eq!(
            render(source).unwrap(),
            "3/3 outage &lt;ops&gt; &lt;ops&gt; +1"
        );
        let error = render("{{ summary }}").unwrap_err();
        assert!(error.contains("there are alerts, color"), "{error}");
    }

    #[test]
    fn a_time_is_written_as_it_is_read() {
        for (source, expected) in [
            ("{{ first_seen|time }}", "Jan 1, 00:00 UTC"),
            ("{{ first_seen|time('%Y/%m/%d') }}", "1970/01/01"),
            ("-{{ resolved_at|time }}-", "--"),
        ] {
            assert_eq!(render(source).as_deref(), Ok(expected), "{source}");
        }
        for (source, expected) in [
            ("{{ title|time }}", "is not a time"),
            ("{{ first_seen|time('%') }}", "line 1"),
        ] {
            let error = render(source).unwrap_err();
            assert!(error.contains(expected), "{source}\n{error}");
        }
    }

    #[test]
    fn each_channel_says_what_it_does_not_take() {
        for (dialect, source, expected) in [
            (&slack::DIALECT, "<u>x</u>", "Slack does not take <u>"),
            (&slack::DIALECT, "<a href=\"a\">x</a>", "https://"),
            (&slack::DIALECT, "{{ 'x' * 3501 }}", "3501 characters"),
            (&discord::DIALECT, "a\n<h1>x</h1>", "does not take <h1>"),
            (&discord::DIALECT, "<b>a\nb</b>", "in the first line"),
            (&discord::DIALECT, "{{ duration }}", "is empty"),
            (
                &discord::DIALECT,
                "<b></b>\nx",
                "the title, and it is empty",
            ),
            (
                &discord::DIALECT,
                "a\n<footer>x</footer>\nb",
                "only be once",
            ),
            (&ntfy::DIALECT, "a\n<b>x</b>", "ntfy does not take <b>"),
            (&ntfy::DIALECT, "a\n{{ 'ñ' * 2049 }}", "4098 bytes"),
            (&gotify::DIALECT, "a\n<i>b</i>", "Gotify does not take <i>"),
            (&webhook::DIALECT, "{{ title }", "syntax error"),
            (&webhook::DIALECT, "{\"a\": {{ title }}", "valid JSON"),
            (&webhook::DIALECT, "{\"a\": \"{{ title }}\"}", "valid JSON"),
        ] {
            let error = render_in(dialect, source).unwrap_err();
            assert!(error.contains(expected), "{source}\n{error}");
        }
    }

    #[test]
    fn every_standard_template_is_a_right_one() {
        let dialects = [
            TELEGRAM,
            &slack::DIALECT,
            &discord::DIALECT,
            &ntfy::DIALECT,
            &gotify::DIALECT,
            &crate::channels::email::DIALECT,
            &webhook::DIALECT,
        ];
        for dialect in dialects {
            let standard = dialect.template(dialect.standard).unwrap();
            for (_, one) in samples(Nature::Task) {
                standard.render(dialect, &one).unwrap();
            }
            if !dialect.standard_group.is_empty() {
                let standard = GroupTemplate::try_from(dialect.standard_group.to_owned());
                standard.unwrap().render(dialect, &group(3)).unwrap();
            }
        }
    }

    #[test]
    fn what_does_not_fit_is_cut_before_giving_up() {
        let mut long = incident();
        long.summary = "🔥".repeat(8_000);
        let page = long.links[0].clone();
        let other = Link {
            title: "é".repeat(300),
            url: "https://example.com".into(),
        };
        long.links = vec![other; 9];
        long.links.push(page);
        let source = "{{ title }}\n{{ summary }}\n{{ 'x' * 3000 }}\n\
                      {% for link in links %}{{ link.title }}{% endfor %}";
        for dialect in [TELEGRAM, &slack::DIALECT, &discord::DIALECT, &ntfy::DIALECT] {
            let template = dialect.template(source).unwrap();
            let drawn = template.render(dialect, &long).unwrap();
            assert!(drawn.text.contains("🔥…"), "{}", drawn.text);
            assert!(drawn.text.ends_with("Go"), "{}", drawn.text);
        }
    }

    /// Nor is it so much that a template stops half way.
    #[test]
    fn the_longest_alert_is_whole_where_there_are_no_limits() {
        let mut long = incident();
        long.title = "é<".repeat(150);
        long.summary = "a&\"".repeat(2_666);
        long.labels = (0..50)
            .map(|label| (format!("label{label}"), "\"".repeat(1_000)))
            .collect();
        long.links = vec![
            Link {
                title: "é".repeat(300),
                url: format!("https://example.com/{}", "&".repeat(1_900)),
            };
            10
        ];
        for dialect in [&crate::channels::email::DIALECT, &webhook::DIALECT] {
            let standard = dialect.template(dialect.standard).unwrap();
            let drawn = standard.render(dialect, &long).unwrap();
            let all = match dialect.format {
                Format::Json => {
                    let json: serde_json::Value = serde_json::from_str(&drawn.text).unwrap();
                    json["summary"].as_str().unwrap().to_owned()
                }
                Format::Message | Format::Email => plain(&drawn.text_nodes),
            };
            assert!(all.contains(&long.summary));
        }
    }

    #[test]
    fn a_template_that_never_works_is_known_from_the_start() {
        let problem = |source: &str| {
            let own = Own {
                template: Some(slack::DIALECT.template(source).unwrap()),
                ..Own::default()
            };
            Templates::new(&slack::DIALECT, "a", own).problem()
        };
        let why = problem("<u>{{ title }}</u>").unwrap();
        assert_eq!(
            why,
            "cannot use the template for outage: Slack does not take <u>"
        );
        assert_eq!(problem("<b>{{ title }}</b>"), None);
        // It is right for those that ended.
        assert_eq!(problem("{{ duration }}"), None);
        assert_eq!(
            problem("{{ title }}{% if quiet %}<u>x</u>{% endif %}").unwrap(),
            "cannot use the template for outage: with one closed without news of it: \
             Slack does not take <u>"
        );
        assert_eq!(
            problem("<a href=\"{{ labels.runbook }}\">Runbook</a>"),
            None
        );
        let own = Own {
            group_templates: [(
                Nature::Task,
                GroupTemplate::try_from("<u>{{ title }}</u>".to_owned()).unwrap(),
            )]
            .into(),
            ..Own::default()
        };
        let why = Templates::new(&slack::DIALECT, "a", own).problem().unwrap();
        assert!(why.contains("group_template for task"), "{why}");
    }

    #[test]
    fn a_problem_goes_away_when_it_works() {
        let source = "{{ title }} {{ 1 / (count - 1) }}";
        let own = Own {
            template: Some(TELEGRAM.template(source).unwrap()),
            ..Own::default()
        };
        let templates = Templates::new(TELEGRAM, "a", own);
        assert_eq!(templates.problem(), None);
        let once = Incident {
            count: 1,
            ..incident()
        };
        assert_eq!(templates.message(&once).message.text, standard(&once));
        assert!(templates.problem().unwrap().contains("for outage"));
        assert!(
            templates
                .message(&incident())
                .message
                .text
                .ends_with(" 1.0")
        );
        assert_eq!(templates.problem(), None);
    }

    #[test]
    fn says_what_no_alert_has() {
        let templates = templates(TELEGRAM);
        let preview = |source: &str| templates.preview(&incident(), Some(source));
        for source in [
            "a\n{% for link in links %}{{ link.address }}{% endfor %}",
            "a\n{{ silenced.who }}",
            "a\n{{ title.text }}",
            "a\n{{ about[0].name|upper }}",
        ] {
            let error = preview(source).unwrap_err();
            assert!(
                error.starts_with("line 2: it uses something"),
                "{source}\n{error}"
            );
        }
        for source in [
            "{{ title }}{{ labels.anything }}{{ labels['a/b']|upper }}{{ links[3].url }}",
            "{{ title }}{% if silenced %}{{ silenced.until|time }}{% endif %}",
            "{{ title }}{% for name, value in labels|items %}{{ name }}{{ value }}{% endfor %}",
            "{{ title }}{{ nothing|default('') if false }}{{ about[1].kind }}",
        ] {
            let result = preview(source);
            if source.contains("nothing") {
                assert!(result.unwrap_err().contains("no variable called"));
            } else {
                assert!(result.is_ok(), "{source}\n{result:?}");
            }
        }
        let group = GroupTemplate::try_from(
            "{{ title }}{% for alert in alerts %}{{ alert.labels.x }}{{ alert.name }}{% endfor %}"
                .to_owned(),
        );
        let own = Own {
            group_template: Some(group.unwrap()),
            ..Own::default()
        };
        let problem = Templates::new(TELEGRAM, "a", own).problem().unwrap();
        assert!(problem.contains("something that no alert has"), "{problem}");
    }

    /// The playground of the demo is open to anybody.
    #[test]
    fn no_template_goes_on_for_ever_or_takes_all_the_memory() {
        let email = &crate::channels::email::DIALECT;
        let twice = "{% set x = x + x %}".repeat(60);
        // For all of them together, so that the checks do not end before they say which.
        let (start, patience) = (
            std::time::Instant::now(),
            std::time::Duration::from_secs(120),
        );
        let pairs = "{% set x = [x, x] %}".repeat(60);
        let hidden = format!("{{# {{{{ ' #}}{{% raw %}}{{{{ \" {{% endraw %}}{pairs}{{{{ x }}}}");
        let bare = "{% set x = x, x %}".repeat(60);
        let defaults = "{% set x = links|map('default', x)|list %}".repeat(60);
        for (dialect, source) in [
            (TELEGRAM, hidden.as_str()),
            (TELEGRAM, &format!("{pairs}{{{{ x|string|length }}}}")),
            (TELEGRAM, &format!("{pairs}{{{{ x == x }}}}")),
            (TELEGRAM, &format!("{bare}{{{{ x }}}}")),
            (
                TELEGRAM,
                &format!(
                    "{{% set x = links %}}{}",
                    defaults.replace("links|map", "links|map(attribute='q')|map")
                ),
            ),
            (TELEGRAM, "{% set ns = namespace(x=[1]) %}{{ ns }}"),
            (TELEGRAM, "{{ dict(a=links) }}"),
            (TELEGRAM, "{{ links|zip(links) }}"),
            (
                TELEGRAM,
                "{% for x in links recursive %}{{ loop([x, x]) }}{% endfor %}",
            ),
            (
                TELEGRAM,
                "{% macro m(x, n) %}{% if n %}{{ m(x + x, n - 1) }}{% else %}{{ x|length }}{% endif %}{% endmacro %}{{ m([1], 60) }}",
            ),
            (
                TELEGRAM,
                &format!("{{% set x = [1] %}}{twice}{{{{ x|length }}}}"),
            ),
            (
                TELEGRAM,
                "{{ title|center(4000000000) }}{{ title|indent(4000000000) }}",
            ),
            (TELEGRAM, "{{ '%4000000000d'|format(1) }}"),
            (TELEGRAM, "{{ 9 ** 9999999999 }}"),
            (TELEGRAM, "{{ range(1000000000)|list|length }}"),
            (TELEGRAM, "{% macro m() %}{{ m() }}{% endmacro %}{{ m() }}"),
            (email, "{{ ('<b>' * 100000)|safe }}"),
            (
                email,
                "{{ ('<b>' * 40000)|safe }}x{{ ('</b>' * 40000)|safe }}",
            ),
            (
                &webhook::DIALECT,
                "{{ ('[' * 200000)|safe }}{{ (']' * 200000)|safe }}",
            ),
        ] {
            let (tell, told) = std::sync::mpsc::channel();
            let own = source.to_owned();
            // With as much room as where it really runs.
            std::thread::Builder::new()
                .stack_size(2 * 1024 * 1024)
                .spawn(move || tell.send(templates(dialect).preview(&incident(), Some(&own))))
                .unwrap();
            let result = told.recv_timeout(patience.saturating_sub(start.elapsed()));
            let result = result.unwrap_or_else(|_| panic!("it did not end: {source}"));
            assert!(
                result.is_err(),
                "{source}\n{:?}",
                result.map(|drawn| drawn.text.len())
            );
        }
    }

    #[test]
    fn what_adds_a_little_is_right() {
        for (source, expected) in [
            ("{{ icon + ' ' + title }}", "🔴 Shop &lt;1&gt; is failing"),
            ("{{ count + 1 }}", "3"),
            ("{{ 'a b&c/d'|urlencode }}", "a%20b%26c/d"),
            ("{% macro m() %}+ + ' +{% endmacro %}{{ m() }}", "+ + ' +"),
            (
                "{% macro m() %}{{ \"\\\"+\" }}{% endmacro %}{{ m() }}",
                "&quot;+",
            ),
            ("{{ (links + about)|length }}", "1"),
            (
                "{{ nature in ['outage', 'task', 'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k', 'l', 'm', 'n', 'o', 'p', 'q'] }}",
                "True",
            ),
            (
                "{% macro m(a, b) %}{{ a }}{{ b }}{% endmacro %}{% if nature in ('outage', 'x') %}{{ m(1, 2) }}{% endif %}",
                "12",
            ),
            (
                "{% for a, b in {'x': 1}|items %}{{ a }}{{ b }}{% endfor %}{% macro m() %}{% endmacro %}",
                "x1",
            ),
            (
                "{{ labels.nothing.at.all }}{{ links[7].url }}{{ service|default('none') }}.",
                "shop.",
            ),
        ] {
            assert_eq!(render(source).as_deref(), Ok(expected), "{source}");
        }
    }
}

//! What people can do about an alert from its message.

use serde_json::{Value, json};

use super::template::escape;
use crate::{
    incident::{Group, Incident, Silence, Status},
    store::{Action, Target},
};

const HOUR: i64 = 3_600;
const DAY: i64 = 24 * HOUR;

/// The buttons of a message: the ones that make sense now.
pub fn keyboard(incident: &Incident) -> Option<Value> {
    if incident.status != Status::Open {
        return None;
    }
    let (acknowledged, silenced) = (
        incident.acknowledged_by.is_some(),
        incident.silenced.is_some(),
    );
    Some(rows(Target::Incident(incident.id), acknowledged, silenced))
}

/// The buttons of a message about several incidents, for all that are open.
pub fn group_keyboard(group: &Group) -> Option<Value> {
    let is_open = |incident: &&Incident| incident.status == Status::Open;
    let open: Vec<&Incident> = group.incidents.iter().filter(is_open).collect();
    if open.is_empty() {
        return None;
    }
    let acknowledged = open.iter().all(|i| i.acknowledged_by.is_some());
    let silenced = open.iter().all(|i| i.silenced.is_some());
    Some(rows(Target::Group(group.id), acknowledged, silenced))
}

fn rows(target: Target, acknowledged: bool, silenced: bool) -> Value {
    let button =
        |text: &str, action: Action| json!({"text": text, "callback_data": data(target, action)});
    let mine = if acknowledged {
        button("↩️ Release", Action::Release)
    } else {
        button("✋ I'm on it", Action::Acknowledge)
    };
    let silence = if silenced {
        vec![button("🔔 Unsilence", Action::Unsilence)]
    } else {
        vec![
            button("🔕 1 hour", Action::Silence(Some(HOUR))),
            button("🔕 1 day", Action::Silence(Some(DAY))),
            button("🔕 Until it ends", Action::Silence(None)),
        ]
    };
    json!({"inline_keyboard": [[mine], silence]})
}

/// What a button sends back, of at most 64 bytes.
fn data(target: Target, action: Action) -> String {
    let target = match target {
        Target::Incident(id) => id.to_string(),
        Target::Group(id) => format!("g{id}"),
    };
    match action {
        Action::Acknowledge => format!("ack:{target}"),
        Action::Release => format!("release:{target}"),
        Action::Silence(Some(seconds)) => format!("silence:{target}:{seconds}"),
        Action::Silence(None) => format!("silence:{target}"),
        Action::Unsilence => format!("unsilence:{target}"),
    }
}

/// What it is about and what to do. An app can send anything, so only what a button
/// says is taken.
pub fn read(data: &str) -> Option<(Target, Action)> {
    let mut parts = data.split(':');
    let (name, target) = (parts.next()?, parts.next()?);
    let target = match target.strip_prefix('g') {
        Some(id) => Target::Group(id.parse().ok()?),
        None => Target::Incident(target.parse().ok()?),
    };
    let action = match (name, parts.next()) {
        ("ack", None) => Action::Acknowledge,
        ("release", None) => Action::Release,
        ("unsilence", None) => Action::Unsilence,
        ("silence", None) => Action::Silence(None),
        ("silence", Some(seconds)) => {
            let seconds = seconds.parse().ok().filter(|s| [HOUR, DAY].contains(s))?;
            Action::Silence(Some(seconds))
        }
        _ => return None,
    };
    parts.next().is_none().then_some((target, action))
}

/// What whoever pressed it sees for a moment.
pub fn answer(action: Action) -> &'static str {
    match action {
        Action::Acknowledge => "You are on it",
        Action::Release => "Nobody is on it now",
        Action::Silence(Some(_)) => "Silenced. If it gets worse, it will tell",
        Action::Silence(None) => "Silenced until it ends. If it gets worse, it will tell",
        Action::Unsilence => "Not silenced any more",
    }
}

/// Adds who is on it and until when it is silenced, whatever the template.
pub fn with_state(mut text: String, incident: &Incident) -> String {
    if incident.status != Status::Open {
        return text;
    }
    if let Some(who) = &incident.acknowledged_by {
        text += &format!("\n✋ {} is on it", escape(who));
    }
    if let Some(silence) = &incident.silenced {
        text += &format!("\n🔕 {}", escape(&silenced(silence)));
    }
    text
}

/// "Silenced by Ana until Jan 2, 15:04 UTC".
pub fn silenced(silence: &Silence) -> String {
    let until = silence.until.map_or_else(
        || "it ends".to_owned(),
        |at| at.strftime("%b %-d, %H:%M UTC").to_string(),
    );
    format!("Silenced by {} until {until}", silence.by)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_button_is_read_as_it_was_written() {
        for action in [
            Action::Acknowledge,
            Action::Release,
            Action::Silence(Some(HOUR)),
            Action::Silence(Some(DAY)),
            Action::Silence(None),
            Action::Unsilence,
        ] {
            for target in [Target::Incident(i64::MAX), Target::Group(i64::MAX)] {
                let data = data(target, action);
                assert!(data.len() <= 64);
                assert_eq!(read(&data), Some((target, action)));
            }
        }
        for wrong in [
            "",
            "ack",
            "ack:x",
            "ack:g",
            "ack:1:2",
            "silence:1:5",
            "silence:1:3600:1",
            "drop:1",
        ] {
            assert_eq!(read(wrong), None, "{wrong}");
        }
    }
}

//! What people can do about an alert from its message.

use serde_json::{Value, json};

use super::template::escape;
use crate::{
    incident::{Incident, Silence, Status},
    store::Action,
};

const HOUR: i64 = 3_600;
const DAY: i64 = 24 * HOUR;

/// The buttons of a message: the ones that make sense now.
pub fn keyboard(incident: &Incident) -> Option<Value> {
    if incident.status != Status::Open {
        return None;
    }
    let button = |text: &str, action: Action| json!({"text": text, "callback_data": data(incident.id, action)});
    let mine = if incident.acknowledged_by.is_some() {
        button("↩️ Release", Action::Release)
    } else {
        button("✋ I'm on it", Action::Acknowledge)
    };
    let silence = if incident.silenced.is_some() {
        vec![button("🔔 Unsilence", Action::Unsilence)]
    } else {
        vec![
            button("🔕 1 hour", Action::Silence(Some(HOUR))),
            button("🔕 1 day", Action::Silence(Some(DAY))),
            button("🔕 Until it ends", Action::Silence(None)),
        ]
    };
    Some(json!({"inline_keyboard": [[mine], silence]}))
}

/// What a button sends back, of at most 64 bytes.
fn data(incident: i64, action: Action) -> String {
    match action {
        Action::Acknowledge => format!("ack:{incident}"),
        Action::Release => format!("release:{incident}"),
        Action::Silence(Some(seconds)) => format!("silence:{incident}:{seconds}"),
        Action::Silence(None) => format!("silence:{incident}"),
        Action::Unsilence => format!("unsilence:{incident}"),
    }
}

/// The incident and what to do. An app can send anything, so only what a button
/// says is taken.
pub fn read(data: &str) -> Option<(i64, Action)> {
    let mut parts = data.split(':');
    let (name, incident) = (parts.next()?, parts.next()?.parse().ok()?);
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
    parts.next().is_none().then_some((incident, action))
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
            let data = data(i64::MAX, action);
            assert!(data.len() <= 64);
            assert_eq!(read(&data), Some((i64::MAX, action)));
        }
        for wrong in [
            "",
            "ack",
            "ack:x",
            "ack:1:2",
            "silence:1:5",
            "silence:1:3600:1",
            "drop:1",
        ] {
            assert_eq!(read(wrong), None, "{wrong}");
        }
    }
}

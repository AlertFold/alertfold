//! Who a destination writes to, to notice that its name is of somebody else now.

use std::collections::BTreeMap;

use alertfold_sdk::Nature;
use sha2::{Digest, Sha256};

use crate::store::{Store, StoreError};

/// What the store remembers.
const RECIPIENTS: &str = "recipients";

/// Who hears of each nature, in the same words while it is the same one: not with a
/// password or a token that can change. They can be secret.
pub type Recipients = BTreeMap<Nature, Vec<String>>;

pub fn of_each(recipients: impl Fn(Nature) -> Vec<String>) -> Recipients {
    let all = Nature::ALL.iter();
    all.map(|&nature| (nature, recipients(nature))).collect()
}

/// Only their hashes: the address of some channels is a secret.
fn hashes(recipients: &Recipients) -> Recipients {
    let hash = |recipient: &String| {
        let hash = Sha256::digest(recipient.as_bytes());
        hash.iter().map(|byte| format!("{byte:02x}")).collect()
    };
    let all = recipients.iter();
    all.map(|(nature, all)| (*nature, all.iter().map(hash).collect()))
        .collect()
}

/// What is for somebody else now.
#[derive(Debug, PartialEq)]
pub enum Changed {
    Nothing,
    Only(Vec<Nature>),
    Everything,
}

/// For which natures nobody that it wrote to is left. With somebody left it is the same
/// destination, or adding a person to an email would lose what waits for the others.
pub async fn changed(
    store: &dyn Store,
    destination: &str,
    recipients: &Recipients,
) -> Result<Changed, StoreError> {
    let before = store.channel_state(destination, RECIPIENTS).await?;
    // Nothing was kept by the versions before this, or not by nature.
    let before = before.and_then(|kept| serde_json::from_str::<Recipients>(&kept).ok());
    let before = before.unwrap_or_default();
    let now = hashes(recipients);
    let is_left = |nature: &Nature, before: &[String]| {
        let now = now.get(nature).map_or(&[][..], Vec::as_slice);
        before.is_empty() || before.iter().any(|one| now.contains(one))
    };
    let natures: Vec<_> = before
        .iter()
        .filter(|(nature, before)| !is_left(nature, before))
        .map(|(nature, _)| *nature)
        .collect();
    Ok(match natures.len() {
        0 => Changed::Nothing,
        all if all == before.len() => Changed::Everything,
        _ => Changed::Only(natures),
    })
}

/// Nobody yet is not kept: whoever comes first gets what waits.
pub async fn remember(
    store: &dyn Store,
    destination: &str,
    recipients: &Recipients,
) -> Result<(), StoreError> {
    let kept = if recipients.values().all(Vec::is_empty) {
        None
    } else {
        serde_json::to_string(&hashes(recipients)).ok()
    };
    store.set_channel_state(destination, RECIPIENTS, kept).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::Sqlite;

    #[tokio::test]
    async fn they_are_others_once_nobody_is_left() {
        let store = Sqlite::in_memory().unwrap();
        let all = |names: &[&str]| of_each(|_| names.iter().map(|n| (*n).into()).collect());
        let now = async |recipients: Recipients| changed(&store, "ops", &recipients).await.unwrap();
        // The first start with this version, and after one that only kept a list.
        assert_eq!(now(all(&["mira"])).await, Changed::Nothing);
        let list = store.set_channel_state("ops", RECIPIENTS, Some("0a1b 2c3d".into()));
        list.await.unwrap();
        assert_eq!(now(all(&["mira"])).await, Changed::Nothing);

        let before = all(&["mira", "teo"]);
        remember(&store, "ops", &before).await.unwrap();
        assert_eq!(now(all(&["teo", "mira"])).await, Changed::Nothing);
        assert_eq!(now(all(&["teo", "ana"])).await, Changed::Nothing);
        assert_eq!(now(all(&["ana"])).await, Changed::Everything);
        assert_eq!(now(all(&[])).await, Changed::Everything);
        let mut tasks = before;
        tasks.insert(Nature::Task, vec!["ana".into()]);
        assert_eq!(now(tasks).await, Changed::Only(vec![Nature::Task]));
        let kept = store.channel_state("ops", RECIPIENTS).await.unwrap();
        assert!(!kept.unwrap().contains("mira"));

        remember(&store, "ops", &all(&[])).await.unwrap();
        assert_eq!(now(all(&["ana"])).await, Changed::Nothing);
    }
}

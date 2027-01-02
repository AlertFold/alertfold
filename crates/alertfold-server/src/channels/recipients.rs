//! Who a destination writes to, to notice that its name is of somebody else now.

use sha2::{Digest, Sha256};

use crate::store::{Store, StoreError};

/// What the store remembers.
const RECIPIENTS: &str = "recipients";

/// Only their hashes: the address of some channels is a secret.
fn hashes(recipients: &[String]) -> Vec<String> {
    let hashes = recipients.iter().map(|recipient| {
        let hash = Sha256::digest(recipient.as_bytes());
        hash.iter().map(|byte| format!("{byte:02x}")).collect()
    });
    hashes.collect()
}

/// Whether nobody that it wrote to is left. With somebody left it is the same destination,
/// or adding a person to an email would lose what waits for the others.
pub async fn are_others(
    store: &dyn Store,
    destination: &str,
    recipients: &[String],
) -> Result<bool, StoreError> {
    // Nothing was kept by the versions before this.
    let Some(before) = store.channel_state(destination, RECIPIENTS).await? else {
        return Ok(false);
    };
    let now = hashes(recipients);
    Ok(!before
        .split(' ')
        .any(|one| now.iter().any(|hash| hash == one)))
}

/// Nobody yet is not kept: whoever comes first gets what waits.
pub async fn remember(
    store: &dyn Store,
    destination: &str,
    recipients: &[String],
) -> Result<(), StoreError> {
    let kept = (!recipients.is_empty()).then(|| hashes(recipients).join(" "));
    store.set_channel_state(destination, RECIPIENTS, kept).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::Sqlite;

    #[tokio::test]
    async fn they_are_others_once_nobody_is_left() {
        let store = Sqlite::in_memory().unwrap();
        let all = |names: &[&str]| -> Vec<String> { names.iter().map(|n| (*n).into()).collect() };
        let others = async |names: &[&str]| are_others(&store, "ops", &all(names)).await.unwrap();
        // The first start with this version.
        assert!(!others(&["mira"]).await);
        remember(&store, "ops", &all(&["mira", "teo"]))
            .await
            .unwrap();
        assert!(!others(&["teo", "mira"]).await);
        assert!(!others(&["teo", "ana"]).await);
        assert!(others(&["ana"]).await);
        assert!(others(&[]).await);
        let kept = store.channel_state("ops", RECIPIENTS).await.unwrap();
        assert!(!kept.unwrap().contains("mira"));
        remember(&store, "ops", &[]).await.unwrap();
        assert!(!others(&["ana"]).await);
    }
}

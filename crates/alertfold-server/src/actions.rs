//! What people do about an alert from its page, as with the buttons of Telegram.

use std::sync::Arc;

use axum::{
    Json,
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use jiff::Timestamp;
use serde::Deserialize;
use tracing::{error, info};

use crate::{
    api,
    app::App,
    config::Access,
    store::{Action, Target},
    web,
};

/// A month. For longer there is "until it ends".
const LONGEST_SILENCE: i64 = 31 * 24 * 3_600;
const MAX_NAME: usize = 64;

/// Every ID in a selection must fit in one atomic request. Allow a signed i64,
/// a comma per ID and room for the JSON envelope and the action.
pub const MAX_BULK_IDS: u32 = 250_000;
pub const MAX_BULK_BODY: usize = MAX_BULK_IDS as usize * 21 + 256;

#[derive(Debug, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum Act {
    Acknowledge,
    Release,
    Silence {
        /// Without them, until it ends.
        #[cfg_attr(test, ts(type = "number | null"))]
        seconds: Option<i64>,
    },
    Unsilence,
}

fn validate(act: Act) -> Result<Action, (StatusCode, &'static str)> {
    Ok(match act {
        Act::Acknowledge => Action::Acknowledge,
        Act::Release => Action::Release,
        Act::Unsilence => Action::Unsilence,
        Act::Silence { seconds } => {
            if seconds.is_some_and(|seconds| !(1..=LONGEST_SILENCE).contains(&seconds)) {
                let why = "a silence is from a second to 31 days, or until it ends";
                return Err((StatusCode::UNPROCESSABLE_ENTITY, why));
            }
            Action::Silence(seconds)
        }
    })
}

#[derive(Deserialize)]
pub struct Bulk {
    ids: Vec<i64>,
    act: Act,
}

pub async fn bulk(
    State(app): State<Arc<App>>,
    headers: HeaderMap,
    Json(Bulk { ids, act }): Json<Bulk>,
) -> Response {
    if web::is_from_another_site(&headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    if ids.len() > MAX_BULK_IDS as usize {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    }
    let action = match validate(act) {
        Ok(action) => action,
        Err(error) => return error.into_response(),
    };
    let who = who(&app.access, &headers);
    match app
        .store
        .act_many(ids, action, who.clone(), Timestamp::now())
        .await
    {
        Ok(count) => {
            if count > 0 {
                info!(count, ?action, who, "done from the alerts list");
                app.ring();
            }
            Json(count).into_response()
        }
        Err(error) => failed(&error),
    }
}

/// Answers how the alert is then.
pub async fn act(
    State(app): State<Arc<App>>,
    Path(id): Path<i64>,
    headers: HeaderMap,
    Json(act): Json<Act>,
) -> Response {
    if web::is_from_another_site(&headers) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let action = match validate(act) {
        Ok(action) => action,
        Err(error) => return error.into_response(),
    };
    let who = who(&app.access, &headers);
    let target = Target::Incident(id);
    let done = app.store.act(None, target, action, &who, Timestamp::now());
    match done.await {
        Ok(true) => {
            info!(incident = id, ?action, who, "done from the page");
            app.ring();
            api::incident(State(app), Path(id)).await
        }
        Ok(false) => match app.store.incident(id).await {
            Ok(Some(_)) => (StatusCode::CONFLICT, "this alert has ended").into_response(),
            Ok(None) => StatusCode::NOT_FOUND.into_response(),
            Err(error) => failed(&error),
        },
        Err(error) => failed(&error),
    }
}

fn failed(error: &crate::store::StoreError) -> Response {
    error!(%error, "cannot act on an alert");
    StatusCode::INTERNAL_SERVER_ERROR.into_response()
}

/// Whoever the proxy says, if it is to be believed, or the one of the password.
fn who(access: &Access, headers: &HeaderMap) -> String {
    let told = access.user_header.as_ref().and_then(|name| {
        // As it comes: names have letters that are not in ASCII.
        let name = String::from_utf8_lossy(headers.get(name)?.as_bytes()).into_owned();
        let name: String = name.trim().chars().take(MAX_NAME).collect();
        (!name.is_empty()).then_some(name)
    });
    told.unwrap_or_else(|| match access.password {
        Some(_) => access.username.clone(),
        None => "Somebody".to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use axum::http::{HeaderName, HeaderValue};

    use super::*;

    #[test]
    fn a_name_is_only_believed_if_the_configuration_says_so() {
        let access = |header: Option<&'static str>, password: Option<&str>| Access {
            username: "admin".into(),
            password: password.map(Into::into),
            user_header: header.map(HeaderName::from_static),
        };
        let mut headers = HeaderMap::new();
        let name = HeaderValue::from_bytes(" Mira Núñez ".as_bytes()).unwrap();
        headers.insert("remote-user", name);
        assert_eq!(who(&access(None, Some("x")), &headers), "admin");
        assert_eq!(who(&access(None, None), &headers), "Somebody");
        let believed = access(Some("remote-user"), None);
        assert_eq!(who(&believed, &headers), "Mira Núñez");
        assert_eq!(who(&believed, &HeaderMap::new()), "Somebody");
        headers.insert("remote-user", HeaderValue::from_static(" "));
        let both = access(Some("remote-user"), Some("x"));
        assert_eq!(who(&both, &headers), "admin");
    }
}

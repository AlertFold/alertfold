use std::sync::{Arc, atomic::Ordering};

use axum::{
    Router,
    body::{self, Body, Bytes},
    extract::{DefaultBodyLimit, Path, Query, Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::{Engine, prelude::BASE64_STANDARD};
use tracing::{debug, error, warn};

use crate::{
    actions, api,
    app::App,
    modules, playground,
    settings::{Source, SourceKind},
    sources,
    sources::SourceError,
    web,
};

const MAX_BODY: usize = 1024 * 1024;
/// A report of Trivy has megabytes. Only for who has a token.
const MAX_EVENTS: usize = 16 * 1024 * 1024;
const MAX_COPY: usize = 100;

pub fn router(app: Arc<App>) -> Router {
    Router::new()
        .route("/", get(web::index))
        .route("/alerts/{id}", get(web::index))
        .route("/trends", get(web::index))
        .route("/alerts", get(web::index))
        .route("/software", get(web::index))
        .route("/websites", get(web::index))
        .route("/websites/{site}", get(web::index))
        .route("/attacks", get(web::index))
        .route("/attacks/{view}", get(web::index))
        .route("/config", get(web::index))
        .route("/config/{view}", get(web::index))
        // Where some of those were before.
        .route("/connections", get(web::index))
        .route("/crowdsec", get(web::index))
        .route("/crowdsec/{view}", get(web::index))
        .route("/api/v1/overview", get(api::overview))
        .route(
            "/api/v1/incidents",
            get(api::incidents)
                .merge(post(actions::bulk).layer(DefaultBodyLimit::max(actions::MAX_BULK_BODY))),
        )
        .route("/api/v1/alert-tallies", get(api::alert_tallies))
        .route("/api/v1/incidents/{id}", get(api::incident))
        .route("/api/v1/incidents/{id}/actions", post(actions::act))
        .route("/api/v1/history", get(api::history))
        .route("/api/v1/software", get(modules::software::page))
        .route("/api/v1/websites", get(modules::websites::page))
        .route("/api/v1/websites/{site}", get(modules::websites::site))
        .route("/api/v1/attacks", get(modules::attacks::page))
        .route("/api/v1/attacks/hours", get(modules::attacks::hours))
        .route("/api/v1/attacks/list", get(modules::attacks::list))
        .route(
            "/api/v1/attacks/addresses",
            get(modules::attacks::addresses),
        )
        .route(
            "/api/v1/crowdsec/health",
            get(modules::crowdsec::health::page),
        )
        .route("/playground", get(web::index))
        .route("/playground/", get(web::index))
        .route("/playground/preview", post(playground::preview))
        .route("/playground/send", post(playground::send))
        .route_layer(middleware::from_fn_with_state(Arc::clone(&app), password))
        .route("/assets/{*name}", get(web::asset))
        .route("/favicon.svg", get(web::icon))
        .route("/theme.js", get(web::theme))
        .route("/healthz", get(healthz))
        .route("/healthz/deliveries", get(deliveries))
        .route("/api/v1/events", post(events))
        .route("/api/v1/sources/{name}/events", post(source_events))
        .route("/telegram/{destination}", post(telegram))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .layer(middleware::map_response(security_headers))
        .with_state(app)
}

/// Which one sent it, of several programs that report the same. In the address, because it is
/// what any tool lets people write. Without anything after the `=`, a variable of its
/// configuration may be missing: it is better to have the alert.
fn copy(query: &[(String, String)]) -> Option<&str> {
    let named = query.iter().filter(|(name, _)| name == "copy");
    let mut copies = named.map(|(_, copy)| copy.trim());
    copies.find(|copy| !copy.is_empty())
}

/// For every kind of source: the token says which one it is, or the signature.
async fn events(
    State(app): State<Arc<App>>,
    Query(query): Query<Vec<(String, String)>>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    ingest(app, None, query, headers, body).await
}

/// For a single named source: only that source's token or signature is accepted.
async fn source_events(
    State(app): State<Arc<App>>,
    Path(name): Path<String>,
    Query(query): Query<Vec<(String, String)>>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    ingest(app, Some(&name), query, headers, body).await
}

/// The answer does not say if it is the name in the address that is wrong, nor if there is such
/// a source. The log does if `owner` sent it, which is no stranger.
fn unknown(
    app: &App,
    target_name: Option<&str>,
    owner: Option<&Source>,
    what: &'static str,
) -> Response {
    if let Some(owner) = owner {
        // Not as it came if there is none: it may be a token that somebody put there.
        let mut sources = app.settings.sources.iter();
        let address = sources.find(|source| target_name == Some(source.name.as_str()));
        let address = address.map(|source| source.name.as_str());
        let error = match address {
            Some(_) => "the address is the one of another source",
            None => "there is no source with the name in the address",
        };
        warn!(source = owner.name, address, error, "refused");
    } else {
        app.strangers.fetch_add(1, Ordering::Relaxed);
    }
    let error = target_name.map_or(what, |_| "the credentials do not match this source");
    (StatusCode::UNAUTHORIZED, error).into_response()
}

async fn ingest(
    app: Arc<App>,
    target_name: Option<&str>,
    query: Vec<(String, String)>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let text = |name: &str| headers.get(name).and_then(|value| value.to_str().ok());
    // Who it is from comes first, and then if that is the source in the address: to look for the
    // one in the address would take a different time if there is none.
    let addressed = |source: &&Source| target_name.is_none_or(|name| name == source.name);
    let owner = authorization(&headers, "Bearer").and_then(|token| app.source(token));
    let token = owner.filter(addressed);
    let signature = text("x-hub-signature-256");
    let max = match (token, signature) {
        (Some(_), _) => MAX_EVENTS,
        // It has to be read to know who it is from.
        (None, Some(_)) => MAX_BODY,
        (None, None) => return unknown(&app, target_name, owner, "unknown token"),
    };
    let Ok(body) = body::to_bytes(body, max).await else {
        return (StatusCode::PAYLOAD_TOO_LARGE, "too large").into_response();
    };
    let signer = match token {
        Some(_) => None,
        None => signature.and_then(|signature| app.signer(signature, &body)),
    };
    let Some(source) = token.or(signer.filter(addressed)) else {
        return unknown(&app, target_name, owner.or(signer), "unknown signature");
    };
    // Each job is one, wherever it runs.
    let copy = copy(&query).filter(|_| source.kind != SourceKind::Jobs);
    if copy.is_some_and(|copy| copy.chars().count() > MAX_COPY) {
        let error = format!("copy is longer than {MAX_COPY} characters");
        warn!(source = source.name, error, "refused");
        return (StatusCode::UNPROCESSABLE_ENTITY, error).into_response();
    }
    // Only for who has a token, so nobody else can fill the log.
    if target_name.is_none() {
        if app.settings.per_source_only {
            let mut error = format!("send to /api/v1/sources/{}/events", source.name);
            // Without it, the first copy that recovers would end the alert of all.
            if let Some(copy) = copy {
                error.push_str("?copy=");
                error.extend(form_urlencoded::byte_serialize(copy.as_bytes()));
            }
            warn!(source = source.name, error, "refused");
            return (StatusCode::FORBIDDEN, error).into_response();
        }
        debug!(source = source.name, copy, "sent to /api/v1/events");
    }
    let events = match sources::parse(source, text("x-github-event"), &body) {
        Ok(events) => events,
        Err(error) => {
            warn!(source = source.name, %error, "refused");
            let status = match error {
                SourceError::Malformed(_) => StatusCode::UNPROCESSABLE_ENTITY,
                SourceError::NotAllowed(_) => StatusCode::FORBIDDEN,
            };
            return (status, error.to_string()).into_response();
        }
    };
    let kept = if source.kind == SourceKind::Jobs {
        app.jobs.report(&app, source, events).await
    } else {
        app.ingest_from(source, copy, events).await
    };
    match kept {
        Ok(()) => StatusCode::ACCEPTED.into_response(),
        Err(error) => {
            error!(source = source.name, %error, "cannot keep an event");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// What people write to a bot that has a webhook.
async fn telegram(
    State(app): State<Arc<App>>,
    Path(destination): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> StatusCode {
    let secret = headers
        .get("x-telegram-bot-api-secret-token")
        .and_then(|secret| secret.to_str().ok());
    let Some(inbox) = secret.and_then(|secret| app.inbox(&destination, secret)) else {
        return StatusCode::UNAUTHORIZED;
    };
    let Ok(update) = serde_json::from_slice(&body) else {
        return StatusCode::UNPROCESSABLE_ENTITY;
    };
    // Telegram tries again if there is no room.
    match inbox.updates.try_send(update) {
        Ok(()) => StatusCode::OK,
        Err(_) => StatusCode::SERVICE_UNAVAILABLE,
    }
}

async fn healthz(State(app): State<Arc<App>>) -> StatusCode {
    match app.store.last_event("").await {
        Ok(_) => StatusCode::OK,
        Err(error) => {
            error!(%error, "unhealthy");
            StatusCode::SERVICE_UNAVAILABLE
        }
    }
}

/// Whether the alerts get where they have to. Not in `/healthz`: restarting
/// Alertfold does not fix a bot that was removed from its group. It does not say
/// which destination, because anyone can ask.
async fn deliveries(State(app): State<Arc<App>>) -> StatusCode {
    for destination in &app.settings.destinations {
        match app.store.stuck(&destination.name).await {
            Ok(false) => {}
            Ok(true) => return StatusCode::SERVICE_UNAVAILABLE,
            Err(error) => {
                error!(%error, "cannot read the deliveries");
                return StatusCode::SERVICE_UNAVAILABLE;
            }
        }
    }
    StatusCode::OK
}

async fn password(State(app): State<Arc<App>>, request: Request, next: Next) -> Response {
    let credentials = authorization(request.headers(), "Basic")
        .and_then(|encoded| BASE64_STANDARD.decode(encoded).ok())
        .and_then(|decoded| String::from_utf8(decoded).ok());
    if app.may_read(credentials.as_deref().and_then(|both| both.split_once(':'))) {
        next.run(request).await
    } else {
        let ask = [(
            header::WWW_AUTHENTICATE,
            "Basic realm=\"Alertfold\", charset=\"UTF-8\"",
        )];
        (StatusCode::UNAUTHORIZED, ask).into_response()
    }
}

fn authorization<'a>(headers: &'a HeaderMap, scheme: &str) -> Option<&'a str> {
    let (found, value) = headers
        .get(header::AUTHORIZATION)?
        .to_str()
        .ok()?
        .split_once(' ')?;
    found.eq_ignore_ascii_case(scheme).then(|| value.trim())
}

async fn security_headers(mut response: Response) -> Response {
    let headers = response.headers_mut();
    for (name, value) in [
        (
            header::CONTENT_SECURITY_POLICY,
            "default-src 'none'; style-src 'self'; form-action 'none'; base-uri 'none'; \
             frame-ancestors 'none'",
        ),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        (header::REFERRER_POLICY, "no-referrer"),
    ] {
        // The pages with scripts have policies of their own.
        headers
            .entry(name)
            .or_insert(HeaderValue::from_static(value));
    }
    response
}

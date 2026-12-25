use std::sync::Arc;

use axum::{
    Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::{Engine, prelude::BASE64_STANDARD};
use tracing::{error, warn};

use crate::{app::App, sources, sources::SourceError, web};

const MAX_BODY: usize = 1024 * 1024;

pub fn router(app: Arc<App>) -> Router {
    Router::new()
        .route("/", get(web::index))
        .route_layer(middleware::from_fn_with_state(Arc::clone(&app), password))
        .route("/style.css", get(web::style))
        .route("/healthz", get(healthz))
        .route("/api/v1/events", post(events))
        .layer(DefaultBodyLimit::max(MAX_BODY))
        .layer(middleware::map_response(security_headers))
        .with_state(app)
}

/// For every kind of source: the token says which one it is.
async fn events(State(app): State<Arc<App>>, headers: HeaderMap, body: Bytes) -> Response {
    let token = authorization(&headers, "Bearer");
    let Some(source) = token.and_then(|token| app.source(token)) else {
        return (StatusCode::UNAUTHORIZED, "unknown token").into_response();
    };
    let events = match sources::parse(source, &body) {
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
    match app.ingest(source, events).await {
        Ok(()) => StatusCode::ACCEPTED.into_response(),
        Err(error) => {
            error!(source = source.name, %error, "cannot keep an event");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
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
        headers.insert(name, HeaderValue::from_static(value));
    }
    response
}

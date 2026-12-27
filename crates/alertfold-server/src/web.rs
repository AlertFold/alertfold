//! The pages, which are in the binary. What they show comes from [`crate::api`].

use alertfold_sdk::Nature;
use axum::{
    extract::Path,
    http::{HeaderMap, StatusCode, header},
    response::{Html, IntoResponse, Response},
};
use rust_embed::{EmbeddedFile, RustEmbed};

const POLICY: &str = "default-src 'none'; style-src 'self'; script-src 'self'; font-src 'self'; \
                      img-src 'self'; connect-src 'self'; form-action 'none'; base-uri 'none'; \
                      frame-ancestors 'none'";
const NOT_BUILT: &str = "<!doctype html><html lang=\"en\"><title>Alertfold</title>\
    <h1>The pages are not in this build</h1>\
    <p>Alerts are still received and sent. To have the pages, run \
    <code>bun install &amp;&amp; bun run build</code> in <code>web/</code> and build \
    Alertfold again.</p></html>";

/// Read from the disk in a debug build.
#[derive(RustEmbed)]
#[folder = "pages"]
struct Files;

/// The same for every address: the script shows the one that it is.
pub async fn index() -> Response {
    page(Files::get("index.html"))
}

fn page(file: Option<EmbeddedFile>) -> Response {
    let headers = [
        (header::CACHE_CONTROL, "no-store"),
        (header::CONTENT_SECURITY_POLICY, POLICY),
    ];
    match file {
        Some(file) => (headers, Html(file.data)).into_response(),
        None => (StatusCode::SERVICE_UNAVAILABLE, headers, Html(NOT_BUILT)).into_response(),
    }
}

pub async fn icon() -> Response {
    file("favicon.svg", &HeaderMap::new(), "public, max-age=86400")
}

/// Their names change with what is in them.
pub async fn asset(Path(name): Path<String>, headers: HeaderMap) -> Response {
    let path = format!("assets/{name}");
    file(&path, &headers, "public, max-age=31536000, immutable")
}

fn file(path: &str, asked: &HeaderMap, cache: &'static str) -> Response {
    let Some(plain) = Files::get(path) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let headers = [
        (header::CONTENT_TYPE, plain.metadata.mimetype().to_owned()),
        (header::CACHE_CONTROL, cache.to_owned()),
        (header::VARY, "accept-encoding".to_owned()),
    ];
    let gzip = asked
        .get(header::ACCEPT_ENCODING)
        .and_then(|accepted| accepted.to_str().ok())
        .is_some_and(|accepted| accepted.contains("gzip"));
    match Files::get(&format!("{path}.gz")).filter(|_| gzip) {
        Some(small) => (headers, [(header::CONTENT_ENCODING, "gzip")], small.data).into_response(),
        None => (headers, plain.data).into_response(),
    }
}

/// Of the playground, with the font of the other pages if they are in this build.
pub async fn style() -> impl IntoResponse {
    let mut css = include_str!("../templates/style.css").to_owned();
    let font = Files::iter().find(|name| name.contains("-latin-wdth-") && name.ends_with(".woff2"));
    if let Some(name) = font {
        css.push_str(&format!(
            "@font-face {{ font-family: \"Special Gothic Variable\"; font-weight: 400 700; \
             font-stretch: 75% 125%; font-display: swap; src: url(/{name}) format(\"woff2\"); }}\n"
        ));
    }
    ([(header::CONTENT_TYPE, "text/css; charset=utf-8")], css)
}

/// Another website open in the same browser cannot use this one. The JSON already
/// stops it; this is for proxies that answer to everybody.
pub fn is_from_another_site(headers: &HeaderMap) -> bool {
    let from = headers
        .get("sec-fetch-site")
        .and_then(|from| from.to_str().ok());
    from.is_some_and(|from| from != "same-origin")
}

pub fn title(nature: Nature) -> &'static str {
    match nature {
        Nature::Outage => "Outages",
        Nature::Degradation => "Degradation",
        Nature::Security => "Security",
        Nature::Vulnerability => "Vulnerabilities",
        Nature::Update => "Updates",
        Nature::Task => "Tasks",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn without_pages_it_says_so() {
        assert_eq!(page(None).status(), StatusCode::SERVICE_UNAVAILABLE);
    }
}

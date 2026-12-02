//! The `ProtectAgainstSpam` middleware.

use laravel::http::{Method, Next, Request, Response, middleware};
use serde_json::{Map, Value};

use crate::config;
use crate::events::SpamDetected;
use crate::spam_protection::SpamProtection;

/// Rejects spam submissions of `POST` forms: PHP's `ProtectAgainstSpam` middleware. Attach it to
/// the routes of your forms, or to a middleware group:
///
/// ```ignore
/// route.post("/contact", contact::store).middleware(laravel_honeypot::protect_against_spam);
/// ```
///
/// A spam request dispatches [`SpamDetected`] and gets the `respond_to_spam_with` response, a
/// blank page by default.
#[middleware]
pub async fn protect_against_spam(mut request: Request, next: Next) -> laravel::Result<Response> {
    if request.method() != Method::POST {
        return Ok(next.run(request).await);
    }

    request.load_input().await?;
    // `$request->all()`: the query string and the body.
    let input: Map<String, Value> = crate::query_input::input(&request)?;
    let config = config::current();
    let result = match &config.spam_protection {
        Some(custom) => (custom.0)(&input),
        None => SpamProtection::check_with(&config, &input),
    };

    if result.is_ok() {
        return Ok(next.run(request).await);
    }

    laravel::event::dispatch(SpamDetected {
        method: request.method().to_string(),
        path: request.path().to_owned(),
        ip: request.ip().to_string(),
        input,
    })
    .await?;

    Ok(match &config.respond_to_spam_with {
        Some(responder) => (responder.0)(),
        None => blank_page(),
    })
}

/// PHP's `BlankPageResponder`: an empty `200` response.
pub fn blank_page() -> Response {
    laravel::http::IntoResponse::into_response("")
}

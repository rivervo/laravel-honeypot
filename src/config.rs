//! The package's settings: `config/honeypot.php`.

use std::fmt;
use std::sync::Arc;

use laravel::config::Section;
use laravel::http::Response;
use serde_json::{Map, Value};

use crate::spam_protection::SpamException;

type CheckFn = dyn Fn(&Map<String, Value>) -> Result<(), SpamException> + Send + Sync;
type RespondFn = dyn Fn() -> Response + Send + Sync;

/// A custom spam check, the `spam_protection` setting: called with the request's input, it
/// returns [`SpamException`] for spam.
#[derive(Clone)]
pub struct CustomSpamProtection(pub(crate) Arc<CheckFn>);

impl fmt::Debug for CustomSpamProtection {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("CustomSpamProtection")
    }
}

/// A custom spam responder, the `respond_to_spam_with` setting: the response a spam request gets.
#[derive(Clone)]
pub struct SpamResponder(pub(crate) Arc<RespondFn>);

impl fmt::Debug for SpamResponder {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("SpamResponder")
    }
}

/// The package's settings: `config/honeypot.php`, with the same environment variables and
/// defaults.
#[derive(Debug, Clone, Section)]
pub struct HoneypotConfig {
    /// Turns the protection on or off: `enabled`, `HONEYPOT_ENABLED`.
    #[env("HONEYPOT_ENABLED", default = true)]
    pub enabled: bool,

    /// The honeypot field's name: `name_field_name`, `HONEYPOT_NAME`.
    #[env("HONEYPOT_NAME", default = "my_name")]
    pub name_field_name: String,

    /// Adds a random suffix to the honeypot field's name: `randomize_name_field_name`,
    /// `HONEYPOT_RANDOMIZE`.
    #[env("HONEYPOT_RANDOMIZE", default = true)]
    pub randomize_name_field_name: bool,

    /// Checks that the form was submitted no sooner than `amount_of_seconds` after it was shown:
    /// `valid_from_timestamp`, `HONEYPOT_VALID_FROM_TIMESTAMP`.
    #[env("HONEYPOT_VALID_FROM_TIMESTAMP", default = true)]
    pub valid_from_timestamp: bool,

    /// The name of the field that holds the encrypted time: `valid_from_field_name`,
    /// `HONEYPOT_VALID_FROM`.
    #[env("HONEYPOT_VALID_FROM", default = "valid_from")]
    pub valid_from_field_name: String,

    /// How many seconds must pass before the form may be submitted: `amount_of_seconds`,
    /// `HONEYPOT_SECONDS`.
    #[env("HONEYPOT_SECONDS", default = 1)]
    pub amount_of_seconds: i64,

    /// The response a spam request gets: `respond_to_spam_with`. `None` responds with a blank
    /// page, PHP's `BlankPageResponder`.
    pub respond_to_spam_with: Option<SpamResponder>,

    /// Checks forms without the honeypot fields too, treating them as spam:
    /// `honeypot_fields_required_for_all_forms`.
    #[section(default = false)]
    pub honeypot_fields_required_for_all_forms: bool,

    /// A custom spam check: `spam_protection`. `None` uses [`SpamProtection`](crate::SpamProtection).
    pub spam_protection: Option<CustomSpamProtection>,

    /// Hides the fields with a `<style>` tag carrying the CSP nonce instead of a `style`
    /// attribute: `with_csp`, `HONEYPOT_WITH_CSP`.
    #[env("HONEYPOT_WITH_CSP", default = false)]
    pub with_csp: bool,
}

impl HoneypotConfig {
    /// Sets a custom spam check: the `spam_protection` class.
    pub fn spam_protection(
        &mut self,
        check: impl Fn(&Map<String, Value>) -> Result<(), SpamException> + Send + Sync + 'static,
    ) -> &mut Self {
        self.spam_protection = Some(CustomSpamProtection(Arc::new(check)));
        self
    }

    /// Sets the response spam gets: the `respond_to_spam_with` class.
    pub fn respond_to_spam_with(&mut self, respond: impl Fn() -> Response + Send + Sync + 'static) -> &mut Self {
        self.respond_to_spam_with = Some(SpamResponder(Arc::new(respond)));
        self
    }
}

/// The application's settings, or the defaults outside an application.
pub(crate) fn current() -> HoneypotConfig {
    if laravel::context::Context::current().is_none() {
        return HoneypotConfig::default();
    }

    laravel::config().get::<HoneypotConfig>().cloned().unwrap_or_default()
}

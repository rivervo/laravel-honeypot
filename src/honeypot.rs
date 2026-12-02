//! `Honeypot`: the fields a form renders.

use laravel::view::Html;
use serde::Serialize;

use crate::config::{self, HoneypotConfig};
use crate::encrypted_time::EncryptedTime;

/// The honeypot settings for a form: PHP's `Honeypot` class.
#[derive(Debug, Clone)]
pub struct Honeypot {
    config: HoneypotConfig,
}

/// The data the honeypot view renders: PHP's `Honeypot::toArray()`, in snake case.
#[derive(Debug, Clone, Serialize)]
pub struct HoneypotData {
    /// `enabled`.
    pub enabled: bool,
    /// `nameFieldName`.
    pub name_field_name: String,
    /// `unrandomizedNameFieldName`.
    pub unrandomized_name_field_name: String,
    /// `validFromFieldName`.
    pub valid_from_field_name: String,
    /// `encryptedValidFrom`.
    pub encrypted_valid_from: String,
    /// `withCsp`.
    pub with_csp: bool,
}

impl Default for Honeypot {
    fn default() -> Self {
        Self::new(config::current())
    }
}

impl Honeypot {
    /// The honeypot with `config`.
    #[must_use]
    pub fn new(config: HoneypotConfig) -> Self {
        Self { config }
    }

    /// `unrandomizedNameFieldName`.
    #[must_use]
    pub fn unrandomized_name_field_name(&self) -> &str {
        &self.config.name_field_name
    }

    /// The honeypot field's name, with a random suffix when randomizing: `nameFieldName`.
    #[must_use]
    pub fn name_field_name(&self) -> String {
        if self.randomize_name_field_name() {
            return format!("{}_{}", self.unrandomized_name_field_name(), laravel::str::random(16));
        }
        self.unrandomized_name_field_name().to_owned()
    }

    /// `randomizeNameFieldName`.
    #[must_use]
    pub fn randomize_name_field_name(&self) -> bool {
        self.config.randomize_name_field_name
    }

    /// `enabled`.
    #[must_use]
    pub fn enabled(&self) -> bool {
        self.config.enabled
    }

    /// `validFromFieldName`.
    #[must_use]
    pub fn valid_from_field_name(&self) -> &str {
        &self.config.valid_from_field_name
    }

    /// When the form may be submitted: now plus `amount_of_seconds`. `validFrom`.
    #[must_use]
    pub fn valid_from(&self) -> laravel::time::Timestamp {
        laravel::now()
            .timestamp()
            .checked_add(laravel::time::SignedDuration::from_secs(self.config.amount_of_seconds))
            .unwrap_or_else(|_| laravel::now().timestamp())
    }

    /// `encryptedValidFrom`.
    ///
    /// # Errors
    ///
    /// Fails when the application has no key.
    pub fn encrypted_valid_from(&self) -> laravel::Result<String> {
        Ok(EncryptedTime::create(self.valid_from())?.to_string())
    }

    /// `withCsp`.
    #[must_use]
    pub fn with_csp(&self) -> bool {
        self.config.with_csp
    }

    /// The view data: `toArray`.
    ///
    /// # Errors
    ///
    /// Fails when the application has no key.
    pub fn to_data(&self) -> laravel::Result<HoneypotData> {
        Ok(HoneypotData {
            enabled: self.enabled(),
            name_field_name: self.name_field_name(),
            unrandomized_name_field_name: self.unrandomized_name_field_name().to_owned(),
            valid_from_field_name: self.valid_from_field_name().to_owned(),
            encrypted_valid_from: self.encrypted_valid_from()?,
            with_csp: self.with_csp(),
        })
    }
}

/// Renders the honeypot fields for a form: PHP's `<x-honeypot />` and `@honeypot`. Pass the
/// result to your view and print it inside the `<form>`:
///
/// ```ignore
/// view("contact", data! { honeypot: laravel_honeypot::honeypot_fields()? })
/// ```
///
/// ```html
/// <form method="POST" action="/contact">
///     {{ honeypot }}
///     ...
/// </form>
/// ```
///
/// It renders the `honeypot::honeypot_form_fields` view, which an application can override at
/// `resources/views/vendor/honeypot/honeypot_form_fields.html`.
///
/// # Errors
///
/// Fails when the application has no key or the view can't render.
pub fn honeypot_fields() -> laravel::Result<Html> {
    laravel::view::view("honeypot::honeypot_form_fields", Honeypot::default().to_data()?).render()
}

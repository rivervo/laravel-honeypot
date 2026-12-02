//! `SpamProtection`: the check of a submitted form.

use serde_json::{Map, Value};

use crate::config::{self, HoneypotConfig};
use crate::encrypted_time::EncryptedTime;

/// The form is spam: `SpamException`.
#[derive(Debug, Clone, Default, PartialEq, Eq, thiserror::Error)]
#[error("The request was detected as spam.")]
pub struct SpamException;

/// Checks a submitted form's honeypot fields: PHP's `SpamProtection` class.
#[derive(Debug, Clone, Copy, Default)]
pub struct SpamProtection;

impl SpamProtection {
    /// Checks `request_fields` with the application's settings: `check`.
    ///
    /// # Errors
    ///
    /// Fails with [`SpamException`] when the honeypot field is missing or filled in, or the form
    /// was submitted too soon.
    pub fn check(&self, request_fields: &Map<String, Value>) -> Result<(), SpamException> {
        Self::check_with(&config::current(), request_fields)
    }

    /// Checks `request_fields` with `config`.
    ///
    /// # Errors
    ///
    /// As [`check`](Self::check).
    pub fn check_with(config: &HoneypotConfig, request_fields: &Map<String, Value>) -> Result<(), SpamException> {
        if !config.enabled {
            return Ok(());
        }

        let mut name_field_name = Some(config.name_field_name.clone());
        if config.randomize_name_field_name {
            name_field_name = request_fields
                .keys()
                .find(|key| key.starts_with(&config.name_field_name))
                .cloned();
        }

        if !Self::should_check_honeypot(config, request_fields, name_field_name.as_deref()) {
            return Ok(());
        }

        let Some(honeypot_value) = name_field_name.as_deref().and_then(|name| request_fields.get(name)) else {
            return Err(SpamException);
        };
        if !matches!(honeypot_value, Value::Null) && honeypot_value.as_str() != Some("") {
            return Err(SpamException);
        }

        if !config.valid_from_timestamp {
            return Ok(());
        }

        let valid_from = request_fields.get(&config.valid_from_field_name);
        let Some(valid_from) = valid_from.filter(|value| php_truthy(value)) else {
            return Err(SpamException);
        };
        let time = valid_from
            .as_str()
            .and_then(|encrypted| EncryptedTime::new(encrypted).ok());
        match time {
            Some(time) if !time.is_future() => Ok(()),
            _ => Err(SpamException),
        }
    }

    fn should_check_honeypot(config: &HoneypotConfig, fields: &Map<String, Value>, name: Option<&str>) -> bool {
        if config.honeypot_fields_required_for_all_forms {
            return true;
        }
        name.is_some_and(|name| fields.contains_key(name)) || fields.contains_key(&config.valid_from_field_name)
    }
}

/// PHP's truthiness of a request value.
fn php_truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(value) => *value,
        Value::Number(number) => number.as_f64() != Some(0.0),
        Value::String(text) => !text.is_empty() && text != "0",
        Value::Array(items) => !items.is_empty(),
        Value::Object(map) => !map.is_empty(),
    }
}

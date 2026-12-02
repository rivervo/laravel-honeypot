//! Preventing spam submitted through forms with a honeypot field and a time check: a port of
//! [spatie/laravel-honeypot](https://github.com/spatie/laravel-honeypot). See the
//! [README](https://github.com/rivervo/laravel-honeypot) for the guide.

mod config;
mod encrypted_time;
pub mod events;
mod honeypot;
mod middleware;
mod provider;
mod query_input;
mod spam_protection;

pub use crate::config::{CustomSpamProtection, HoneypotConfig, SpamResponder};
pub use crate::encrypted_time::{EncryptedTime, InvalidTimestamp};
pub use crate::honeypot::{Honeypot, HoneypotData, honeypot_fields};
pub use crate::middleware::{blank_page, protect_against_spam};
pub use crate::provider::HoneypotServiceProvider;
pub use crate::spam_protection::{SpamException, SpamProtection};

//! The service provider: `HoneypotServiceProvider`.

use laravel::config::{Config, Env};
use laravel::container::Registrar;
use laravel::foundation::ServiceProvider;

/// Registers the [`HoneypotConfig`](crate::HoneypotConfig) section and the
/// `honeypot::honeypot_form_fields` view:
///
/// ```ignore
/// Application::configure()
///     .with_providers(|providers| {
///         providers.add(laravel_honeypot::HoneypotServiceProvider);
///     })
/// ```
#[derive(Debug, Clone, Copy, Default)]
pub struct HoneypotServiceProvider;

impl ServiceProvider for HoneypotServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        app.views().namespace("honeypot", laravel::embed!("resources/views"));
    }
}

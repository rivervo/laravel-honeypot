//! A port of the PHP package's `ProtectAgainstSpamTest`, `HoneypotTest` and the Blade tests,
//! where they map. Livewire isn't ported (see the README).

use laravel::foundation::ApplicationBuilder;
use laravel::testing::prelude::*;
use laravel_honeypot::events::SpamDetected;
use laravel_honeypot::{EncryptedTime, Honeypot, HoneypotConfig, HoneypotServiceProvider, honeypot_fields};

async fn ok() -> &'static str {
    "ok"
}

fn configure(config: impl Fn(&mut HoneypotConfig) + Send + Sync + 'static) -> ApplicationBuilder {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([("APP_KEY", "base64:2fl+Ktvkfl+Fuz4Qp/A75G2RTiWVA/ZoKZvp6fiiM10=")])
        .with_providers(|providers| {
            providers.add(HoneypotServiceProvider);
        })
        .with_config(move |settings, _| config(settings.section_mut::<HoneypotConfig>()))
        .with_routing(|routing, _| {
            routing.api(|route| {
                route
                    .any("/test", ok)
                    .middleware(laravel_honeypot::protect_against_spam);
            });
        })
}

fn not_randomized(config: &mut HoneypotConfig) {
    config.randomize_name_field_name = false;
}

fn create() -> Application {
    configure(not_randomized).create()
}

fn create_randomized() -> Application {
    configure(|_| {}).create()
}

fn create_required_for_all() -> Application {
    configure(|config| {
        config.randomize_name_field_name = false;
        config.honeypot_fields_required_for_all_forms = true;
    })
    .create()
}

fn create_disabled() -> Application {
    configure(|config| {
        config.randomize_name_field_name = false;
        config.enabled = false;
    })
    .create()
}

fn create_without_timestamp() -> Application {
    configure(|config| {
        config.randomize_name_field_name = false;
        config.valid_from_timestamp = false;
    })
    .create()
}

fn valid_from(seconds_from_now: i64) -> String {
    let time = laravel::now()
        .timestamp()
        .checked_add(laravel::time::SignedDuration::from_secs(seconds_from_now))
        .expect("a time");
    EncryptedTime::create(time).expect("an encrypted time").to_string()
}

async fn passes(app: &Application, form: Vec<(String, String)>) {
    app.post("/api/test").form(form).await.assert_ok().assert_see("ok");
}

async fn fails(app: &Application, form: Vec<(String, String)>) {
    let response = app.post("/api/test").form(form).await;
    response.assert_ok();
    assert_eq!(response.text(), "", "The request unexpectedly passed spam protection.");
}

fn field(name: &str, value: &str) -> (String, String) {
    (name.to_owned(), value.to_owned())
}

#[laravel::test(app = create)]
async fn requests_that_do_not_use_the_honeypot_fields_succeed_without_random_name(app: Application) {
    passes(&app, vec![]).await;
}

#[laravel::test(app = create_randomized)]
async fn requests_that_do_not_use_the_honeypot_fields_succeed_with_random_name(app: Application) {
    passes(&app, vec![]).await;
}

#[laravel::test(app = create_required_for_all)]
async fn requests_without_the_fields_fail_when_missing_fields_enabled(app: Application) {
    fails(&app, vec![]).await;
}

#[laravel::test(app = create)]
async fn requests_that_post_an_empty_value_for_the_honeypot_name_field_do_succeed(app: Application) {
    passes(&app, vec![field("my_name", ""), field("valid_from", &valid_from(0))]).await;
}

#[laravel::test(app = create)]
async fn requests_that_post_the_honeypot_name_field_with_content_do_not_succeed(app: Application) {
    let events = laravel::event::fake();
    fails(&app, vec![field("my_name", "value")]).await;
    fails(&app, vec![field("my_name", "0")]).await;
    events.assert_dispatched_times::<SpamDetected>(2);
}

/// PHP checks `$request->all()`, which holds the query string too.
#[laravel::test(app = create)]
async fn honeypot_fields_in_the_query_string_of_a_post_are_checked(app: Application) {
    let events = laravel::event::fake();
    let response = app
        .post("/api/test?my_name=value")
        .form(Vec::<(String, String)>::new())
        .await;
    response.assert_ok();
    assert_eq!(response.text(), "", "The request unexpectedly passed spam protection.");
    events.assert_dispatched_times::<SpamDetected>(1);

    app.post("/api/test?my_name=value")
        .form([field("my_name", ""), field("valid_from", &valid_from(0))])
        .await
        .assert_ok()
        .assert_see("ok");
}

#[laravel::test(app = create_disabled)]
async fn requests_will_always_succeed_when_the_package_is_not_enabled(app: Application) {
    passes(&app, vec![field("my_name", "value")]).await;
}

#[laravel::test(app = create)]
async fn requests_will_always_succeed_when_the_method_is_not_post(app: Application) {
    app.get("/api/test?my_name=value").await.assert_ok().assert_see("ok");
    app.put("/api/test")
        .form([("my_name", "value")])
        .await
        .assert_ok()
        .assert_see("ok");
    app.patch("/api/test")
        .form([("my_name", "value")])
        .await
        .assert_ok()
        .assert_see("ok");
    app.delete("/api/test")
        .form([("my_name", "value")])
        .await
        .assert_ok()
        .assert_see("ok");
}

#[laravel::test(app = create)]
async fn submissions_that_are_posted_too_soon_will_be_marked_as_spam(app: Application) {
    fails(&app, vec![field("my_name", ""), field("valid_from", &valid_from(60))]).await;
}

#[laravel::test(app = create_without_timestamp)]
async fn early_submissions_pass_when_the_timestamp_check_is_disabled(app: Application) {
    passes(&app, vec![field("my_name", ""), field("valid_from", &valid_from(60))]).await;
}

#[laravel::test(app = create_randomized)]
async fn submission_with_random_generated_name_for_the_honeypot_name_field_do_succeed(app: Application) {
    let name = format!("my_name-{}", laravel::str::random(16));
    passes(&app, vec![field(&name, ""), field("valid_from", &valid_from(0))]).await;
}

#[laravel::test(app = create_randomized)]
async fn submissions_that_are_posted_with_invalid_payload_will_be_marked_as_spam(app: Application) {
    let name = format!("my_name{}", laravel::str::random(16));
    fails(&app, vec![field(&name, ""), field("valid_from", "SomeRandomString")]).await;
}

#[laravel::test(app = create_randomized)]
async fn honeypot_setup(_app: Application) {
    let honeypot = Honeypot::default();
    assert!(honeypot.enabled());
    assert_eq!(honeypot.unrandomized_name_field_name(), "my_name");
    assert!(honeypot.name_field_name().starts_with("my_name_"));
    assert_eq!(honeypot.name_field_name().len(), "my_name_".len() + 16);
    assert_eq!(honeypot.valid_from_field_name(), "valid_from");
    let encrypted = honeypot.encrypted_valid_from().expect("an encrypted time");
    assert!(EncryptedTime::new(&encrypted).expect("a valid time").is_future());
}

#[laravel::test(app = create)]
async fn honeypot_name_is_not_randomized_when_disabled(_app: Application) {
    assert_eq!(Honeypot::default().name_field_name(), "my_name");
}

#[laravel::test(app = create)]
async fn the_honeypot_fields_render(_app: Application) {
    let html = honeypot_fields().expect("the fields").into_string();
    assert!(
        html.contains(r#"<div id="my_name_wrap" style="display: none" aria-hidden="true">"#),
        "{html}"
    );
    assert!(html.contains(r#"name="my_name""#));
    assert!(html.contains(r#"name="valid_from""#));
    assert!(!html.contains("<style"));
}

fn create_with_csp() -> Application {
    configure(|config| {
        config.randomize_name_field_name = false;
        config.with_csp = true;
    })
    .create()
}

#[laravel::test(app = create_with_csp)]
async fn the_fields_are_hidden_with_a_style_tag_with_a_nonce_when_csp_is_enabled(_app: Application) {
    laravel::view::use_csp_nonce("nonce123");
    let html = honeypot_fields().expect("the fields").into_string();
    assert!(
        html.contains(r#"<style nonce="nonce123">#my_name_wrap { display: none; }</style>"#),
        "{html}"
    );
    assert!(html.contains(r#"<div id="my_name_wrap" aria-hidden="true">"#), "{html}");
}

fn create_disabled_render() -> Application {
    configure(|config| config.enabled = false).create()
}

#[laravel::test(app = create_disabled_render)]
async fn nothing_renders_when_disabled(_app: Application) {
    assert_eq!(honeypot_fields().expect("the fields").into_string().trim(), "");
}

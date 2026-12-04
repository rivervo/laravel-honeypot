# Honeypot for Laravel Rust

`laravel-honeypot` is a port of [spatie/laravel-honeypot](https://github.com/spatie/laravel-honeypot) to [Laravel Rust](https://crates.io/crates/laravel-rust). It protects your forms from spam bots with an invisible honeypot field and a check that the form wasn't submitted faster than a person could fill it in.

> [!NOTE]
> This is a community port maintained by [Rivervo](https://github.com/rivervo). It is not an official Spatie package. It follows spatie/laravel-honeypot **4.7.3**: the same fields, settings, environment variables, checks and blank-page response, with Rust naming. All credit for the design goes to [Spatie](https://spatie.be) and the package's contributors.

- [Installation](#installation)
- [Adding the fields to a form](#adding-the-fields-to-a-form)
- [Protecting routes](#protecting-routes)
- [Settings](#settings)
- [Custom responses and checks](#custom-responses-and-checks)
- [Events](#events)
- [Testing](#testing)
- [Differences from PHP](#differences-from-php)
- [Not yet ported (planned for a later release)](#not-yet-ported-planned-for-a-later-release)
- [License](#license)

## Installation

```shell
cargo add laravel-honeypot
```

Register the service provider in `src/app.rs`:

```rust
Application::configure()
    .with_providers(|providers| {
        providers.add(laravel_honeypot::HoneypotServiceProvider);
    })
```

The time check encrypts the form's time with your application key, so `APP_KEY` must be set.

## Adding the fields to a form

Render the fields, PHP's `<x-honeypot />`, and print them inside your form:

```rust
pub async fn create() -> laravel::Result<View> {
    Ok(view("contact", data! { honeypot: laravel_honeypot::honeypot_fields()? }))
}
```

```html
<form method="POST" action="/contact">
    {{ csrf_field() }}
    {{ honeypot }}
    <input name="name" type="text">
</form>
```

The fields come from the `honeypot::honeypot_form_fields` view. Override it at `resources/views/vendor/honeypot/honeypot_form_fields.html`.

## Protecting routes

Add the `protect_against_spam` middleware to the routes that receive the form:

```rust
route.post("/contact", contact::store).middleware(laravel_honeypot::protect_against_spam);
```

Only `POST` requests are checked. A form is spam when the honeypot field is filled in or missing, or when it's submitted sooner than `amount_of_seconds` after it was rendered. Forms without the honeypot fields pass, unless `honeypot_fields_required_for_all_forms` is on.

You can also check input yourself with `SpamProtection.check(&input)`.

## Settings

The `HoneypotConfig` section is PHP's `config/honeypot.php`, with the same environment variables and defaults:

| Field | Environment variable | Default |
| --- | --- | --- |
| `enabled` | `HONEYPOT_ENABLED` | `true` |
| `name_field_name` | `HONEYPOT_NAME` | `my_name` |
| `randomize_name_field_name` | `HONEYPOT_RANDOMIZE` | `true` |
| `valid_from_timestamp` | `HONEYPOT_VALID_FROM_TIMESTAMP` | `true` |
| `valid_from_field_name` | `HONEYPOT_VALID_FROM` | `valid_from` |
| `amount_of_seconds` | `HONEYPOT_SECONDS` | `1` |
| `honeypot_fields_required_for_all_forms` | | `false` |
| `with_csp` | `HONEYPOT_WITH_CSP` | `false` |

With `with_csp`, the fields are hidden by a `<style>` tag carrying the request's CSP nonce (`view::use_csp_nonce`) instead of a `style` attribute.

## Custom responses and checks

PHP's `respond_to_spam_with` and `spam_protection` classes are closures here:

```rust
Application::configure()
    .with_config(|config, _| {
        let honeypot = config.section_mut::<HoneypotConfig>();
        honeypot.respond_to_spam_with(|| "Spam detected.".into_response());
        honeypot.spam_protection(|input| {
            // Return Err(SpamException) for spam...
            Ok(())
        });
    })
```

The default response is a blank `200` page, PHP's `BlankPageResponder`.

## Events

A spam request dispatches `laravel_honeypot::events::SpamDetected`, PHP's `SpamDetectedEvent`:

```rust
#[listener]
async fn log_spam(event: Event<SpamDetected>) -> laravel::Result<()> {
    tracing::warn!(ip = event.ip, path = event.path, "Spam detected");
    Ok(())
}
```

## Testing

```shell
cargo test --all-features
```

The tests port the PHP package's `ProtectAgainstSpamTest`, `HoneypotTest` and Blade rendering tests.

## Differences from PHP

- `SpamDetected` carries the request's method, path, IP and input instead of the request object.
- The responder and custom check are closures instead of classes.
- The encrypted time uses Laravel Rust's encryption, so a form rendered by a PHP application can't be checked by a Rust one (and the other way round).

## Not yet ported (planned for a later release)

- Livewire support (`UsesSpamProtection`, `HoneypotData`): Laravel Rust has no Livewire.
- The `@honeypot` Blade directive: use `honeypot_fields()`.

## License

MIT. See [LICENSE.md](LICENSE.md).

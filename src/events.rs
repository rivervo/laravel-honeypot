//! The package's event: `SpamDetectedEvent`.

use laravel::event::Event;
use serde_json::{Map, Value};

/// A request was detected as spam: `SpamDetectedEvent`. PHP passes the request; this event
/// carries what a listener usually needs from it.
#[derive(Debug, Clone, Event)]
pub struct SpamDetected {
    /// The request's method.
    pub method: String,
    /// The request's path.
    pub path: String,
    /// The client's IP address.
    pub ip: String,
    /// The request's input.
    pub input: Map<String, Value>,
}

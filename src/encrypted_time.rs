//! `EncryptedTime`: a time encrypted with the application key.

use laravel::time::Timestamp;

/// The timestamp couldn't be decrypted or isn't a valid timestamp: `InvalidTimestamp`.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("Timestamp {0} is invalid")]
pub struct InvalidTimestamp(pub String);

/// A time encrypted with the application key: `EncryptedTime`. The form carries it, so a bot
/// can't forge when the form was shown.
#[derive(Debug, Clone)]
pub struct EncryptedTime {
    seconds: i64,
    encrypted: String,
}

impl EncryptedTime {
    /// Encrypts `time`: `EncryptedTime::create`.
    ///
    /// # Errors
    ///
    /// Fails when the application has no key.
    pub fn create(time: Timestamp) -> laravel::Result<Self> {
        let seconds = time.as_second();
        let encrypted = laravel::crypt::encrypt_string(&seconds.to_string())?;
        Ok(Self { seconds, encrypted })
    }

    /// Decrypts an encrypted time: `new EncryptedTime($encryptedTime)`.
    ///
    /// # Errors
    ///
    /// Fails with [`InvalidTimestamp`] when the value can't be decrypted or isn't a positive
    /// whole number of seconds.
    pub fn new(encrypted: &str) -> Result<Self, InvalidTimestamp> {
        let timestamp =
            laravel::crypt::decrypt_string(encrypted).map_err(|_| InvalidTimestamp(encrypted.to_owned()))?;
        let seconds = timestamp
            .parse::<i64>()
            .ok()
            .filter(|seconds| seconds.to_string() == timestamp && *seconds > 0 && *seconds < i64::MAX)
            .ok_or_else(|| InvalidTimestamp(timestamp.clone()))?;
        Ok(Self {
            seconds,
            encrypted: encrypted.to_owned(),
        })
    }

    /// Whether the time is still in the future: `isFuture`.
    #[must_use]
    pub fn is_future(&self) -> bool {
        self.seconds > laravel::now().timestamp().as_second()
    }
}

impl std::fmt::Display for EncryptedTime {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.encrypted)
    }
}

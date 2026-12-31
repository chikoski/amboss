use std::env::{self, VarError};
use std::fmt;
use std::io::{self, Write};

use reqwest::header::HeaderValue;
use thiserror::Error;

use crate::gemini::GEMINI_API_KEY_ENV;

pub const KEYCHAIN_SERVICE: &str = "amboss";
pub const KEYCHAIN_ACCOUNT: &str = "gemini-api-key";

pub const OS_KEYCHAIN_SUPPORTED: bool = cfg!(any(
    target_os = "macos",
    target_os = "linux",
    target_os = "windows",
    target_os = "freebsd",
    target_os = "openbsd"
));

#[derive(Debug, Error)]
pub enum AuthError {
    #[error(
        "GEMINI_API_KEY is not set or empty, and no key is stored in the OS keychain; \
         run `amboss auth login` or set the GEMINI_API_KEY environment variable"
    )]
    MissingApiKey,

    #[error("API key must not be empty")]
    EmptyApiKey,

    #[error("invalid Gemini API key: {reason}")]
    InvalidApiKey { reason: String },

    #[error(
        "OS keychain is not supported in this environment ({detail}); \
         set the GEMINI_API_KEY environment variable instead"
    )]
    KeychainUnsupported { detail: String },

    #[error(
        "OS keychain is unavailable ({detail}); \
         in headless or restricted environments, set the GEMINI_API_KEY environment variable instead"
    )]
    KeychainUnavailable { detail: String },

    #[error(
        "failed to read API key from interactive terminal ({detail}); \
         in headless or non-interactive environments, set the GEMINI_API_KEY environment variable instead"
    )]
    PromptUnavailable { detail: String },

    #[error("failed to write output: {0}")]
    Output(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApiKeySource {
    Environment,
    Keychain,
}

#[derive(Clone, PartialEq, Eq)]
pub struct ResolvedApiKey {
    pub api_key: String,
    pub source: ApiKeySource,
}

impl fmt::Debug for ResolvedApiKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResolvedApiKey")
            .field("api_key", &"[REDACTED]")
            .field("source", &self.source)
            .finish()
    }
}

pub trait SecretStore: Send + Sync {
    fn check_available(&self) -> Result<(), AuthError> {
        Ok(())
    }

    fn get_api_key(&self) -> Result<Option<String>, AuthError>;

    fn set_api_key(&self, api_key: &str) -> Result<(), AuthError>;

    fn delete_api_key(&self) -> Result<bool, AuthError>;
}

#[derive(Debug, Clone)]
pub struct OsKeychainStore {
    service: String,
    account: String,
}

impl Default for OsKeychainStore {
    fn default() -> Self {
        Self::new(KEYCHAIN_SERVICE, KEYCHAIN_ACCOUNT)
    }
}

impl OsKeychainStore {
    #[must_use]
    pub fn new(service: impl Into<String>, account: impl Into<String>) -> Self {
        Self {
            service: service.into(),
            account: account.into(),
        }
    }

    fn entry(&self) -> Result<keyring_core::Entry, AuthError> {
        self.check_available()?;
        let store = build_platform_store()?;
        keyring_core::Entry::new_in_store(&store, &self.service, &self.account)
            .map_err(map_keyring_error)
    }
}

fn build_platform_store() -> Result<std::sync::Arc<keyring_core::CredentialStore>, AuthError> {
    #[cfg(target_os = "macos")]
    {
        apple_native_keyring_store::keychain::Store::new()
            .map(|s| s as std::sync::Arc<keyring_core::CredentialStore>)
            .map_err(map_keyring_error)
    }
    #[cfg(target_os = "windows")]
    {
        windows_native_keyring_store::Store::new()
            .map(|s| s as std::sync::Arc<keyring_core::CredentialStore>)
            .map_err(map_keyring_error)
    }
    #[cfg(any(target_os = "linux", target_os = "freebsd", target_os = "openbsd"))]
    {
        zbus_secret_service_keyring_store::Store::new()
            .map(|s| s as std::sync::Arc<keyring_core::CredentialStore>)
            .map_err(map_keyring_error)
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "windows",
        target_os = "linux",
        target_os = "freebsd",
        target_os = "openbsd"
    )))]
    {
        Err(AuthError::KeychainUnsupported {
            detail: format!("unsupported platform `{}`", env::consts::OS),
        })
    }
}

impl SecretStore for OsKeychainStore {
    fn check_available(&self) -> Result<(), AuthError> {
        if !OS_KEYCHAIN_SUPPORTED {
            return Err(AuthError::KeychainUnsupported {
                detail: format!("unsupported platform `{}`", env::consts::OS),
            });
        }
        Ok(())
    }

    fn get_api_key(&self) -> Result<Option<String>, AuthError> {
        let entry = self.entry()?;
        match entry.get_password() {
            Ok(secret) => Ok(Some(secret)),
            Err(keyring_core::Error::NoEntry) => Ok(None),
            Err(err) => Err(map_keyring_error(err)),
        }
    }

    fn set_api_key(&self, api_key: &str) -> Result<(), AuthError> {
        let entry = self.entry()?;
        entry.set_password(api_key).map_err(map_keyring_error)
    }

    fn delete_api_key(&self) -> Result<bool, AuthError> {
        let entry = self.entry()?;
        match entry.delete_credential() {
            Ok(()) => Ok(true),
            Err(keyring_core::Error::NoEntry) => Ok(false),
            Err(err) => Err(map_keyring_error(err)),
        }
    }
}

fn map_keyring_error(err: keyring_core::Error) -> AuthError {
    match err {
        keyring_core::Error::BadEncoding(_) => AuthError::KeychainUnavailable {
            detail: "stored credential is not valid UTF-8".to_owned(),
        },
        keyring_core::Error::BadDataFormat(_, _) => AuthError::KeychainUnavailable {
            detail: "stored credential data is malformed".to_owned(),
        },
        keyring_core::Error::Ambiguous(items) => AuthError::KeychainUnavailable {
            detail: format!(
                "multiple matching credentials ({}) found in OS keychain",
                items.len()
            ),
        },
        keyring_core::Error::NotSupportedByStore(detail) => {
            AuthError::KeychainUnsupported { detail }
        }
        other => AuthError::KeychainUnavailable {
            detail: other.to_string(),
        },
    }
}

pub fn validate_api_key(raw: &str) -> Result<String, AuthError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(AuthError::EmptyApiKey);
    }
    HeaderValue::from_str(trimmed).map_err(|_| AuthError::InvalidApiKey {
        reason: "contains invalid HTTP header characters".to_owned(),
    })?;
    Ok(trimmed.to_owned())
}

pub fn resolve_api_key(store: &dyn SecretStore) -> Result<ResolvedApiKey, AuthError> {
    resolve_api_key_with(|k| env::var(k), store)
}

pub fn resolve_api_key_with<F>(
    env_lookup: F,
    store: &dyn SecretStore,
) -> Result<ResolvedApiKey, AuthError>
where
    F: Fn(&str) -> Result<String, VarError>,
{
    match env_lookup(GEMINI_API_KEY_ENV) {
        Ok(val) => {
            if val.trim().is_empty() {
                return Err(AuthError::MissingApiKey);
            }
            Ok(ResolvedApiKey {
                api_key: val,
                source: ApiKeySource::Environment,
            })
        }
        Err(VarError::NotUnicode(_)) => Err(AuthError::InvalidApiKey {
            reason: format!("{GEMINI_API_KEY_ENV} is not valid UTF-8"),
        }),
        Err(VarError::NotPresent) => match store.get_api_key()? {
            Some(val) if !val.trim().is_empty() => {
                let api_key = validate_api_key(&val)?;
                Ok(ResolvedApiKey {
                    api_key,
                    source: ApiKeySource::Keychain,
                })
            }
            Some(_) | None => Err(AuthError::MissingApiKey),
        },
    }
}

pub fn prompt_password_hidden(prompt: &str) -> io::Result<String> {
    rpassword::prompt_password(prompt)
}

pub fn run_auth_login_with<F, E, W>(
    store: &dyn SecretStore,
    prompt_secret: F,
    env_lookup: E,
    out: &mut W,
) -> Result<(), AuthError>
where
    F: FnOnce(&str) -> io::Result<String>,
    E: Fn(&str) -> Result<String, VarError>,
    W: Write,
{
    store.check_available()?;
    let raw =
        prompt_secret("Enter Gemini API key: ").map_err(|err| AuthError::PromptUnavailable {
            detail: err.to_string(),
        })?;
    let api_key = validate_api_key(&raw)?;
    store.set_api_key(&api_key)?;

    writeln!(out, "Stored Gemini API key in OS keychain.")
        .map_err(|err| AuthError::Output(err.to_string()))?;

    match env_lookup(GEMINI_API_KEY_ENV) {
        Ok(ref v) if !v.trim().is_empty() => {
            writeln!(
                out,
                "Note: {GEMINI_API_KEY_ENV} is currently set in the environment and takes precedence over the OS keychain."
            )
            .map_err(|err| AuthError::Output(err.to_string()))?;
        }
        Err(VarError::NotUnicode(_)) => {
            writeln!(
                out,
                "Note: {GEMINI_API_KEY_ENV} is currently set to an invalid non-UTF-8 value and will cause startup to fail until unset or fixed."
            )
            .map_err(|err| AuthError::Output(err.to_string()))?;
        }
        Ok(_) | Err(VarError::NotPresent) => {}
    }

    Ok(())
}

pub fn run_auth_status_with<E, W>(
    store: &dyn SecretStore,
    env_lookup: E,
    out: &mut W,
) -> Result<(), AuthError>
where
    E: Fn(&str) -> Result<String, VarError>,
    W: Write,
{
    let env_state = match env_lookup(GEMINI_API_KEY_ENV) {
        Ok(val) if !val.trim().is_empty() => EnvState::Active,
        Ok(_) => EnvState::Empty,
        Err(VarError::NotUnicode(_)) => EnvState::InvalidUtf8,
        Err(VarError::NotPresent) => EnvState::Unset,
    };

    match env_state {
        EnvState::Active => {
            writeln!(out, "{GEMINI_API_KEY_ENV}: set (environment variable)")
        }
        EnvState::Empty => writeln!(out, "{GEMINI_API_KEY_ENV}: set but empty"),
        EnvState::InvalidUtf8 => writeln!(out, "{GEMINI_API_KEY_ENV}: invalid (not valid UTF-8)"),
        EnvState::Unset => writeln!(out, "{GEMINI_API_KEY_ENV}: not set"),
    }
    .map_err(|err| AuthError::Output(err.to_string()))?;

    let keychain_configured = match store.get_api_key() {
        Ok(Some(val)) if !val.trim().is_empty() => {
            if env_state == EnvState::Unset {
                writeln!(out, "OS keychain: configured (active)")
            } else {
                writeln!(out, "OS keychain: configured")
            }
            .map_err(|err| AuthError::Output(err.to_string()))?;
            true
        }
        Ok(Some(_)) | Ok(None) => {
            writeln!(out, "OS keychain: not configured")
                .map_err(|err| AuthError::Output(err.to_string()))?;
            false
        }
        Err(err) => {
            writeln!(out, "OS keychain: unavailable ({err})")
                .map_err(|err| AuthError::Output(err.to_string()))?;
            if env_state == EnvState::Active {
                writeln!(
                    out,
                    "Active source: {GEMINI_API_KEY_ENV} environment variable"
                )
                .map_err(|err| AuthError::Output(err.to_string()))?;
                return Ok(());
            }
            if env_state == EnvState::InvalidUtf8 {
                writeln!(
                    out,
                    "Active source: invalid {GEMINI_API_KEY_ENV} environment variable"
                )
                .map_err(|err| AuthError::Output(err.to_string()))?;
                return Err(AuthError::InvalidApiKey {
                    reason: format!("{GEMINI_API_KEY_ENV} is not valid UTF-8"),
                });
            }
            return Err(err);
        }
    };

    match env_state {
        EnvState::Active => {
            writeln!(
                out,
                "Active source: {GEMINI_API_KEY_ENV} environment variable"
            )
            .map_err(|err| AuthError::Output(err.to_string()))?;
        }
        EnvState::InvalidUtf8 => {
            writeln!(
                out,
                "Active source: invalid {GEMINI_API_KEY_ENV} environment variable"
            )
            .map_err(|err| AuthError::Output(err.to_string()))?;
            return Err(AuthError::InvalidApiKey {
                reason: format!("{GEMINI_API_KEY_ENV} is not valid UTF-8"),
            });
        }
        EnvState::Empty => {
            writeln!(
                out,
                "Active source: none ({GEMINI_API_KEY_ENV} is empty; unset it or set a valid value)"
            )
            .map_err(|err| AuthError::Output(err.to_string()))?;
        }
        EnvState::Unset if keychain_configured => {
            writeln!(out, "Active source: OS keychain")
                .map_err(|err| AuthError::Output(err.to_string()))?;
        }
        EnvState::Unset => {
            writeln!(
                out,
                "Active source: none (run 'amboss auth login' or set {GEMINI_API_KEY_ENV})"
            )
            .map_err(|err| AuthError::Output(err.to_string()))?;
        }
    }

    Ok(())
}

pub fn run_auth_logout_with<E, W>(
    store: &dyn SecretStore,
    env_lookup: E,
    out: &mut W,
) -> Result<(), AuthError>
where
    E: Fn(&str) -> Result<String, VarError>,
    W: Write,
{
    let removed = store.delete_api_key()?;
    if removed {
        writeln!(out, "Removed Gemini API key from OS keychain.")
    } else {
        writeln!(out, "No Gemini API key found in OS keychain.")
    }
    .map_err(|err| AuthError::Output(err.to_string()))?;

    match env_lookup(GEMINI_API_KEY_ENV) {
        Ok(ref v) if !v.trim().is_empty() => {
            writeln!(
                out,
                "Note: {GEMINI_API_KEY_ENV} is still set in your shell environment."
            )
            .map_err(|err| AuthError::Output(err.to_string()))?;
        }
        Err(VarError::NotUnicode(_)) => {
            writeln!(
                out,
                "Note: {GEMINI_API_KEY_ENV} is still set to an invalid non-UTF-8 value in your shell environment."
            )
            .map_err(|err| AuthError::Output(err.to_string()))?;
        }
        Ok(_) | Err(VarError::NotPresent) => {}
    }

    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EnvState {
    Active,
    Empty,
    InvalidUtf8,
    Unset,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn map_keyring_error_redacts_secrets_and_guides_env_fallback() {
        let secret_bytes = b"raw-secret-bytes".to_vec();
        let bad_encoding = map_keyring_error(keyring_core::Error::BadEncoding(secret_bytes));
        assert!(matches!(
            bad_encoding,
            AuthError::KeychainUnavailable { .. }
        ));
        let msg = bad_encoding.to_string();
        assert!(msg.contains("not valid UTF-8"));
        assert!(msg.contains(GEMINI_API_KEY_ENV));
        assert!(!msg.contains("raw-secret-bytes"));

        let bad_data = map_keyring_error(keyring_core::Error::BadDataFormat(
            b"malformed-secret-bytes".to_vec(),
            Box::new(io::Error::other("bad format")),
        ));
        assert!(matches!(bad_data, AuthError::KeychainUnavailable { .. }));
        let msg = bad_data.to_string();
        assert!(msg.contains("malformed"));
        assert!(msg.contains(GEMINI_API_KEY_ENV));
        assert!(!msg.contains("malformed-secret-bytes"));

        let mock_store: std::sync::Arc<keyring_core::CredentialStore> =
            keyring_core::mock::Store::new().unwrap();
        let entry1 = keyring_core::Entry::new_in_store(&mock_store, "svc", "usr").unwrap();
        let entry2 = keyring_core::Entry::new_in_store(&mock_store, "svc", "usr").unwrap();
        let ambiguous = map_keyring_error(keyring_core::Error::Ambiguous(vec![entry1, entry2]));
        assert!(matches!(ambiguous, AuthError::KeychainUnavailable { .. }));
        let msg = ambiguous.to_string();
        assert!(msg.contains("multiple matching credentials (2)"));
        assert!(msg.contains(GEMINI_API_KEY_ENV));
        assert!(!msg.contains("Cred"));

        let unsupported = map_keyring_error(keyring_core::Error::NotSupportedByStore(
            "backend disabled".to_owned(),
        ));
        assert!(matches!(unsupported, AuthError::KeychainUnsupported { .. }));
        assert!(unsupported.to_string().contains(GEMINI_API_KEY_ENV));

        let cases = [
            keyring_core::Error::NoStorageAccess(Box::new(io::Error::other("locked"))),
            keyring_core::Error::PlatformFailure(Box::new(io::Error::other("dbus offline"))),
            keyring_core::Error::TooLong("service".to_owned(), 64),
            keyring_core::Error::Invalid("account".to_owned(), "empty".to_owned()),
        ];
        for err in cases {
            let mapped = map_keyring_error(err);
            assert!(matches!(mapped, AuthError::KeychainUnavailable { .. }));
            assert!(mapped.to_string().contains(GEMINI_API_KEY_ENV));
        }
    }
}

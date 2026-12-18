//! Plexar Vault core: encrypted store, references, output scrubber, pre-set actions.
pub mod actions;
pub mod key;
pub mod recovery;
pub mod reference;
pub mod run;
pub mod scrub;
pub mod store;

pub use key::{KeySource, KeyringKey, StaticKey};
pub use actions::{Action, ActionInfo, ActionInput, ActionKind, ActionOutput};
pub use store::{valid_name, Kind, Secret, SecretInfo, Vault};

/// Errors never carry a secret value (I4); `UnknownSecret` carries only the name.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("keyring error: {0}")]
    Keyring(String),
    #[error("decryption failed (wrong key or tampered store)")]
    Decrypt,
    #[error("store file is corrupt")]
    Corrupt,
    #[error("invalid secret name")]
    BadName,
    #[error("unknown secret: {0}")]
    UnknownSecret(String),
    #[error("unknown action: {0}")]
    UnknownAction(String),
    #[error("invalid action: {0}")]
    InvalidAction(&'static str),
    #[error("bad input: {0}")]
    BadInput(&'static str),
    /// Carries only the transport error kind, never the URL or headers.
    #[error("http error: {0}")]
    Http(String),
    /// A run-as-user action that could not be handed to the app, or failed there. Never carries a value.
    #[error("{0}")]
    RunAsUser(String),
    #[error("vault file is older than the last save (rolled back?); refusing to open")]
    Rollback,
    #[error("secret already exists; change it in the Plexar Vault app")]
    Exists(String),
}

pub type Result<T> = std::result::Result<T, Error>;

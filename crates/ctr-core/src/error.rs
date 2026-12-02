use thiserror::Error;

#[derive(Debug, Error)]
pub enum Error {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("unrecognized or unsupported file format")]
    UnknownFormat,
    #[error("invalid {0}: {1}")]
    Invalid(&'static str, String),
    #[error("missing key: {0} (configure your keys in the settings)")]
    MissingKey(String),
    #[error("missing seed for title {0:016X} (add it to seeddb.bin)")]
    MissingSeed(u64),
    #[error("seed for title {0:016X} does not match")]
    WrongSeed(u64),
    #[error("verification failed for {0}: wrong keys or corrupted file")]
    Verification(String),
    #[error("unsupported: {0}")]
    Unsupported(String),
    #[error("operation cancelled")]
    Cancelled,
}

pub type Result<T> = std::result::Result<T, Error>;

pub(crate) fn invalid<T>(what: &'static str, msg: impl Into<String>) -> Result<T> {
    Err(Error::Invalid(what, msg.into()))
}

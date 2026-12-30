//! Error types and stable error codes for `hex-editor`.

#![forbid(unsafe_code)]

use std::fmt;

#[cfg(feature = "nsh")]
use nsh_core::element::{JsError, codes};

/// Convenient result alias for `hex-editor` operations.
pub type Result<T> = std::result::Result<T, HexError>;

/// Error returned by `hex-editor` and `nsh-hex` operations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HexError {
    /// Caller supplied an invalid argument, malformed hex string, or invalid option.
    InvalidArgument(String),
    /// Requested offset or byte range exceeds the document bounds.
    OutOfBounds {
        /// Requested byte offset.
        offset: u64,
        /// Requested byte length.
        length: u64,
        /// Current document length in bytes.
        doc_len: u64,
    },
    /// Requested file path does not exist.
    NotFound(String),
    /// Document has no associated file path (use `save_as` instead of `save`).
    NoPath,
    /// Underlying filesystem I/O error.
    Io(String),
    /// Search pattern syntax is invalid.
    InvalidPattern(String),
    /// Schema definition is invalid or references a missing/incompatible field.
    InvalidSchema(String),
    /// Binary data did not satisfy a schema constraint (e.g., magic bytes mismatch or EOF).
    SchemaDecode(String),
    /// Host or NSH capability sandbox refused access.
    AccessDenied {
        /// Human-readable refusal reason.
        message: String,
        /// Capability category (`"fs.read"` or `"fs.write"`).
        capability: String,
        /// Denied path or target.
        target: String,
    },
    /// Feature or native filesystem access is unavailable on the current platform.
    Unsupported(String),
}

impl HexError {
    /// Returns a stable, machine-readable error code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::InvalidArgument(_) => "EINVAL",
            Self::OutOfBounds { .. } => "ERANGE",
            Self::NotFound(_) => "ENOENT",
            Self::NoPath => "ERR_NO_PATH",
            Self::Io(_) => "EIO",
            Self::InvalidPattern(_) => "ERR_INVALID_PATTERN",
            Self::InvalidSchema(_) => "ERR_INVALID_SCHEMA",
            Self::SchemaDecode(_) => "ERR_SCHEMA_DECODE",
            Self::AccessDenied { .. } => "ERR_ACCESS_DENIED",
            Self::Unsupported(_) => "ERR_UNSUPPORTED",
        }
    }
}

impl fmt::Display for HexError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidArgument(msg)
            | Self::NotFound(msg)
            | Self::Io(msg)
            | Self::InvalidPattern(msg)
            | Self::InvalidSchema(msg)
            | Self::SchemaDecode(msg)
            | Self::Unsupported(msg) => f.write_str(msg),
            Self::OutOfBounds {
                offset,
                length,
                doc_len,
            } => write!(f, "byte range [{offset}..{offset}+{length}] exceeds document length {doc_len}"),
            Self::NoPath => f.write_str("document has no associated file path; call saveAs(path)"),
            Self::AccessDenied { message, .. } => f.write_str(message),
        }
    }
}

impl std::error::Error for HexError {}

impl From<std::io::Error> for HexError {
    fn from(err: std::io::Error) -> Self {
        match err.kind() {
            std::io::ErrorKind::NotFound => Self::NotFound(err.to_string()),
            _ => Self::Io(err.to_string()),
        }
    }
}

#[cfg(feature = "nsh")]
impl From<HexError> for JsError {
    fn from(error: HexError) -> Self {
        let code = error.code();
        match error {
            HexError::AccessDenied {
                message,
                capability,
                target,
            } => JsError::access_denied(message, &capability, target),
            HexError::OutOfBounds { .. } => JsError::Range(error.to_string()).with_code(code),
            HexError::InvalidArgument(msg) | HexError::InvalidPattern(msg) | HexError::InvalidSchema(msg) => {
                JsError::Type(msg).with_code(code)
            },
            HexError::Unsupported(msg) => JsError::Error(msg).with_code(codes::UNAVAILABLE),
            other => JsError::Error(other.to_string()).with_code(code),
        }
    }
}

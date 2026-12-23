//! Structured, strongly typed error definitions for `aemacs-index`.
//!
//! # Complexity / Invariants
//!
//! - Every [`AxError`] variant maps deterministically via [`AxError::code`] to an
//!   [`AxErrorCode`] with a stable `SCREAMING_SNAKE_CASE` wire string and `CLI` exit
//!   code in `1..=8` (and JSON-RPC `-32602` for [`AxErrorCode::AxErrSchemaValidation`]).

use core::fmt;

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Machine-readable error codes emitted by `aemacs-index` across `CLI` and `MCP` boundaries.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AxErrorCode {
    /// Internal I/O or index failure (`exit 1`).
    AxErrInternal,
    /// Schema or CLI usage validation failure (`exit 2`, JSON-RPC `-32602`).
    AxErrSchemaValidation,
    /// Path escaped the workspace confinement boundary (`exit 3`).
    AxErrConfinement,
    /// Access to protected VCS or index metadata was denied (`exit 3`).
    AxErrProtectedMetadata,
    /// A precondition or safety guard failed (`exit 4`).
    AxErrPreconditionFailed,
    /// An atomic batch transaction was rolled back (`exit 5`).
    AxErrBatchRolledBack,
    /// The requested symbol, path, or target was not found (`exit 6`).
    AxErrNotFound,
    /// A required semantic backend (`LSP`/`SCIP`) is unavailable (`exit 7`).
    AxErrSemanticUnavailable,
    /// A resource budget or archive safety limit was exceeded (`exit 8`).
    AxErrResourceOrSecurityCap,
}

impl AxErrorCode {
    /// Returns the canonical `SCREAMING_SNAKE_CASE` wire string for this error code.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AxErrInternal => "AX_ERR_INTERNAL",
            Self::AxErrSchemaValidation => "AX_ERR_SCHEMA_VALIDATION",
            Self::AxErrConfinement => "AX_ERR_CONFINEMENT",
            Self::AxErrProtectedMetadata => "AX_ERR_PROTECTED_METADATA",
            Self::AxErrPreconditionFailed => "AX_ERR_PRECONDITION_FAILED",
            Self::AxErrBatchRolledBack => "AX_ERR_BATCH_ROLLED_BACK",
            Self::AxErrNotFound => "AX_ERR_NOT_FOUND",
            Self::AxErrSemanticUnavailable => "AX_ERR_SEMANTIC_UNAVAILABLE",
            Self::AxErrResourceOrSecurityCap => "AX_ERR_RESOURCE_OR_SECURITY_CAP",
        }
    }

    /// Maps this error code to its deterministic `CLI` process exit code (`1..=8`).
    #[must_use]
    pub const fn exit_code(self) -> u8 {
        match self {
            Self::AxErrInternal => 1,
            Self::AxErrSchemaValidation => 2,
            Self::AxErrConfinement | Self::AxErrProtectedMetadata => 3,
            Self::AxErrPreconditionFailed => 4,
            Self::AxErrBatchRolledBack => 5,
            Self::AxErrNotFound => 6,
            Self::AxErrSemanticUnavailable => 7,
            Self::AxErrResourceOrSecurityCap => 8,
        }
    }

    /// Returns the JSON-RPC 2.0 numeric error code when specified by the protocol.
    #[must_use]
    pub const fn json_rpc_code(self) -> Option<i32> {
        match self {
            Self::AxErrSchemaValidation => Some(-32602),
            Self::AxErrInternal
            | Self::AxErrConfinement
            | Self::AxErrProtectedMetadata
            | Self::AxErrPreconditionFailed
            | Self::AxErrBatchRolledBack
            | Self::AxErrNotFound
            | Self::AxErrSemanticUnavailable
            | Self::AxErrResourceOrSecurityCap => None,
        }
    }
}

impl fmt::Display for AxErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Exhaustive domain error taxonomy for `aemacs-index`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum AxError {
    /// Internal I/O or index state failure (`exit 1`).
    #[error("internal I/O or index error: {message}")]
    InternalIoOrIndexError {
        /// Human-readable diagnostic message.
        message: String,
    },
    /// Request schema or CLI usage validation failure (`exit 2`, JSON-RPC `-32602`).
    #[error("schema or usage validation error: {message}")]
    SchemaOrUsageValidation {
        /// Human-readable validation failure description.
        message: String,
    },
    /// Workspace confinement boundary violation (`exit 3`).
    #[error("workspace confinement violation for '{path}': {reason}")]
    ConfinementViolation {
        /// Offending raw path input.
        path: String,
        /// Reason the path was rejected.
        reason: String,
    },
    /// Attempted access to protected repository or index metadata (`exit 3`).
    #[error("access to protected workspace metadata denied: '{path}'")]
    ProtectedWorkspaceMetadata {
        /// Offending protected relative path.
        path: String,
    },
    /// Precondition, staleness, or safety guard failure (`exit 4`).
    #[error("precondition or guard failed: {message}")]
    PreconditionOrGuardFailed {
        /// Explanation of the violated precondition.
        message: String,
    },
    /// Atomic batch mutation transaction rolled back (`exit 5`).
    #[error("batch transaction '{transaction_id}' rolled back at step '{failed_step_id}': {cause}")]
    BatchTransactionRolledBack {
        /// Unique identifier of the aborted batch transaction.
        transaction_id: String,
        /// Identifier of the step that triggered rollback.
        failed_step_id: String,
        /// Root failure cause reported by the failing step.
        cause: String,
    },
    /// Requested file, symbol, node, or target was not found (`exit 6`).
    #[error("target not found: '{target}'")]
    TargetNotFound {
        /// Identifier or path of the missing target.
        target: String,
    },
    /// Optional semantic backend (`LSP`/`SCIP`) is unavailable (`exit 7`).
    #[error("semantic backend unavailable for '{language}': {guidance}")]
    SemanticBackendUnavailable {
        /// Language requiring the semantic backend.
        language: String,
        /// Actionable remediation guidance.
        guidance: String,
    },
    /// Resource cap exceeded or potentially malicious archive rejected (`exit 8`).
    #[error("resource limit or malicious archive rejected: {reason}")]
    ResourceLimitOrMaliciousArchive {
        /// Reason the limit or security check triggered.
        reason: String,
    },
}

impl AxError {
    /// Returns the canonical [`AxErrorCode`] corresponding to this error variant.
    #[must_use]
    pub const fn code(&self) -> AxErrorCode {
        match self {
            Self::InternalIoOrIndexError { .. } => AxErrorCode::AxErrInternal,
            Self::SchemaOrUsageValidation { .. } => AxErrorCode::AxErrSchemaValidation,
            Self::ConfinementViolation { .. } => AxErrorCode::AxErrConfinement,
            Self::ProtectedWorkspaceMetadata { .. } => AxErrorCode::AxErrProtectedMetadata,
            Self::PreconditionOrGuardFailed { .. } => AxErrorCode::AxErrPreconditionFailed,
            Self::BatchTransactionRolledBack { .. } => AxErrorCode::AxErrBatchRolledBack,
            Self::TargetNotFound { .. } => AxErrorCode::AxErrNotFound,
            Self::SemanticBackendUnavailable { .. } => AxErrorCode::AxErrSemanticUnavailable,
            Self::ResourceLimitOrMaliciousArchive { .. } => AxErrorCode::AxErrResourceOrSecurityCap,
        }
    }

    /// Maps this error to its deterministic `CLI` process exit code (`1..=8`).
    #[must_use]
    pub const fn exit_code(&self) -> u8 {
        self.code().exit_code()
    }

    /// Returns the JSON-RPC 2.0 error code when applicable.
    #[must_use]
    pub const fn json_rpc_code(&self) -> Option<i32> {
        self.code().json_rpc_code()
    }
}

#[cfg(test)]
mod tests {
    use super::{AxError, AxErrorCode};

    #[test]
    fn error_exit_codes_and_wire_strings_match_contract() -> Result<(), serde_json::Error> {
        let cases = [
            (
                AxError::InternalIoOrIndexError {
                    message: "boom".into(),
                },
                AxErrorCode::AxErrInternal,
                "AX_ERR_INTERNAL",
                1_u8,
                None,
            ),
            (
                AxError::SchemaOrUsageValidation {
                    message: "bad args".into(),
                },
                AxErrorCode::AxErrSchemaValidation,
                "AX_ERR_SCHEMA_VALIDATION",
                2_u8,
                Some(-32602),
            ),
            (
                AxError::ConfinementViolation {
                    path: "../escape".into(),
                    reason: "traversal".into(),
                },
                AxErrorCode::AxErrConfinement,
                "AX_ERR_CONFINEMENT",
                3_u8,
                None,
            ),
            (
                AxError::ProtectedWorkspaceMetadata {
                    path: ".git/config".into(),
                },
                AxErrorCode::AxErrProtectedMetadata,
                "AX_ERR_PROTECTED_METADATA",
                3_u8,
                None,
            ),
            (
                AxError::PreconditionOrGuardFailed {
                    message: "stale".into(),
                },
                AxErrorCode::AxErrPreconditionFailed,
                "AX_ERR_PRECONDITION_FAILED",
                4_u8,
                None,
            ),
            (
                AxError::BatchTransactionRolledBack {
                    transaction_id: "tx-1".into(),
                    failed_step_id: "step-2".into(),
                    cause: "conflict".into(),
                },
                AxErrorCode::AxErrBatchRolledBack,
                "AX_ERR_BATCH_ROLLED_BACK",
                5_u8,
                None,
            ),
            (
                AxError::TargetNotFound {
                    target: "foo::bar".into(),
                },
                AxErrorCode::AxErrNotFound,
                "AX_ERR_NOT_FOUND",
                6_u8,
                None,
            ),
            (
                AxError::SemanticBackendUnavailable {
                    language: "rust".into(),
                    guidance: "install rust-analyzer".into(),
                },
                AxErrorCode::AxErrSemanticUnavailable,
                "AX_ERR_SEMANTIC_UNAVAILABLE",
                7_u8,
                None,
            ),
            (
                AxError::ResourceLimitOrMaliciousArchive {
                    reason: "zip bomb".into(),
                },
                AxErrorCode::AxErrResourceOrSecurityCap,
                "AX_ERR_RESOURCE_OR_SECURITY_CAP",
                8_u8,
                None,
            ),
        ];

        for (err, expected_code, expected_wire, expected_exit, expected_rpc) in cases {
            assert_eq!(err.code(), expected_code);
            assert_eq!(err.code().as_str(), expected_wire);
            assert_eq!(err.code().to_string(), expected_wire);
            assert_eq!(err.exit_code(), expected_exit);
            assert_eq!(err.json_rpc_code(), expected_rpc);

            let serialized = serde_json::to_string(&expected_code)?;
            assert_eq!(serialized, format!("\"{expected_wire}\""));
            let roundtrip: AxErrorCode = serde_json::from_str(&serialized)?;
            assert_eq!(roundtrip, expected_code);
        }

        Ok(())
    }
}

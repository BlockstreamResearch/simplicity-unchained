use crate::kernel;

/// Errors of the SDK. Match on the variants to react to a failure.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The contract, transaction or policy evaluation failed locally.
    #[error(transparent)]
    Kernel(#[from] kernel::Error),
    /// SimplicityHL compilation, arguments or witness values are wrong.
    #[error("{0}")]
    Compile(String),
    /// A value given to the SDK is wrong.
    #[error("{0}")]
    Invalid(String),
    /// The selected coins don't cover the payments and the fee.
    #[error("insufficient {asset}: {available} available, {required} required")]
    InsufficientFunds {
        /// Asset ID.
        asset: String,
        /// In the asset's smallest units.
        available: u64,
        /// In the asset's smallest units, fee included.
        required: u64,
    },
    /// The service answered something that doesn't match the local result. Don't sign,
    /// fund or broadcast.
    #[error("the service can't be trusted: {0}")]
    Untrusted(String),
    /// The service or Esplora refused the request.
    #[error("request failed with HTTP {status}: {message}")]
    Service {
        /// HTTP status code.
        status: u16,
        /// The service's stable error code, such as `policy_rejected`.
        code: Option<String>,
        /// Explanation for people.
        message: String,
    },
    /// The request couldn't be sent or the answer couldn't be read.
    #[error("{0}")]
    Transport(String),
}

/// A result with the SDK's [`enum@Error`].
pub type Result<T, E = Error> = std::result::Result<T, E>;

impl Error {
    /// Whether the policy itself refused the transaction, locally or at the service.
    pub fn is_policy_rejection(&self) -> bool {
        match self {
            Self::Kernel(kernel::Error::Rejected { .. }) => true,
            Self::Service { code, .. } => code.as_deref() == Some("policy_rejected"),
            _ => false,
        }
    }
}

pub(crate) fn invalid(message: impl std::fmt::Display) -> Error {
    Error::Invalid(message.to_string())
}

/// The kernel doesn't count outputs at higher addresses as change.
pub(crate) fn check_change(path: crate::Path) -> Result<()> {
    match path.index < crate::kernel::MAX_OUTPUT_INDEX {
        true => Ok(()),
        false => Err(invalid(format!("{path} is too high for a change address"))),
    }
}

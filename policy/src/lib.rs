//! The `bitcoin-native` and `liquid-native` profiles.
//!
//! The co-signing service and the client SDK share this crate, so that both derive the same
//! contract and reach the same verdict:
//!
//! 1. [`Contract`] derives a wallet from a policy, the service's base key, the user's and
//!    recovery extended keys, and a recovery delay. Its [`Contract::descriptor`] is standard.
//! 2. [`bitcoin::Spend`] and [`liquid::Spend`] check a PSBT or PSET against the contract.
//! 3. [`CheckedSpend::evaluate`] runs the policy.
//!
//! Decoding an untrusted program can exhaust the stack or never finish. Call
//! [`Contract::from_spec`], [`Contract::from_json`] and [`CheckedSpend::evaluate`] on one only
//! in a process that can be killed. [`Contract::with_cmr`] doesn't decode the program.

pub mod api;
pub mod bitcoin;
mod contract;
mod engine;
pub mod liquid;
mod network;
#[cfg(feature = "plugins")]
pub mod plugins;
mod spend;

pub use contract::{CONTRACT_FORMAT, Contract, ContractSpec, Delay, Keys, Path, key_expression};
pub use engine::program_cmr;
pub use network::{Chain, Network};
pub use simplicity;
pub use spend::{CheckedSpend, Digest, Input, Output, OwnInput, Summary};

/// Inputs and outputs that one transaction may have.
pub const MAX_INPUTS: usize = 32;
pub const MAX_OUTPUTS: usize = 32;
/// Outputs at this address index or above don't count as the contract's. Otherwise someone
/// with the user key could hide coins at an address that no search finds.
pub const MAX_OUTPUT_INDEX: u32 = 100_000;
/// Serialized size of a PSBT or PSET.
pub const MAX_TRANSACTION_BYTES: usize = 1024 * 1024;
/// Static cost bound of one evaluation.
pub const MAX_COST_MILLIWEIGHT: u32 = 10_000_000;

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The contract itself is malformed.
    #[error("invalid contract: {0}")]
    Contract(String),
    /// The program or its witness can't be decoded.
    #[error("invalid program or witness: {0}")]
    Program(String),
    /// The transaction can't be checked or isn't allowed, whatever the policy says.
    #[error("invalid transaction: {0}")]
    Transaction(String),
    /// The policy ran and refused the transaction.
    #[error("policy rejected input {input}: {reason}")]
    Rejected { input: usize, reason: String },
    /// A custom jet plugin can't be loaded.
    #[error("jet plugin: {0}")]
    Plugin(String),
    /// The program needs more than the profile allows.
    #[error("execution limit: {0}")]
    Limit(String),
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

pub(crate) fn contract_error(message: impl std::fmt::Display) -> Error {
    Error::Contract(message.to_string())
}

pub(crate) fn transaction_error(message: impl std::fmt::Display) -> Error {
    Error::Transaction(message.to_string())
}

/// Fails with [`Error::Transaction`] unless the condition holds.
macro_rules! require {
    ($condition:expr, $($message:tt)+) => {
        if !$condition {
            return Err($crate::transaction_error(format!($($message)+)));
        }
    };
}
pub(crate) use require;

#![doc = include_str!("../README.md")]

mod approval;
pub mod bitcoin;
mod cosign;
mod error;
#[cfg(feature = "blocking")]
mod esplora;
#[cfg(any(feature = "blocking", feature = "async"))]
mod http;
mod key;
pub mod liquid;
mod policy;
mod rules;

pub use approval::{Approval, ApprovalRequest, approvals_witness};
pub use cosign::{CosignRequest, check_capabilities, check_contract};
pub use error::{Error, Result};
#[cfg(feature = "blocking")]
pub use esplora::{Coins, Esplora};
#[cfg(feature = "async")]
pub use http::AsyncCosigner;
#[cfg(feature = "blocking")]
pub use http::Cosigner;
#[cfg(feature = "plugins")]
pub use kernel::plugins::JetPlugin;
pub use key::AccountKey;
pub use policy::{Declared, Policy};
pub use rules::Rules;
pub use simplicity_unchained_policy::{
    self as kernel, Chain, CheckedSpend, Contract, ContractSpec, Delay, Digest, MAX_INPUTS,
    MAX_OUTPUTS, Network, Path, Summary, api,
};
pub use simplicityhl;

/// Encodes a compiled program for [`ContractSpec::program`].
pub(crate) fn base64(bytes: &[u8]) -> String {
    use kernel::simplicity::base64::{Engine as _, engine::general_purpose::STANDARD};
    STANDARD.encode(bytes)
}

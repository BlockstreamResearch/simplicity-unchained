//! JSON messages between clients and the co-signing service.
//!
//! Paths are `/simplicity-unchained/{bitcoin,liquid}/{capabilities,contract,evaluate,sign}`.
//! Programs, witnesses and transactions are base64; keys and signatures are hex.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use simplicity::base64::{Engine as _, engine::general_purpose::STANDARD};

use crate::{Chain, ContractSpec, Error, MAX_TRANSACTION_BYTES, Network, Result, Summary};

/// First part of every path.
pub const PREFIX: &str = "/simplicity-unchained";

/// `GET capabilities`: what the service runs. Pin `service_key` before funding.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Capabilities {
    pub profile: String,
    pub profile_hash: String,
    pub network: Network,
    pub service_key: String,
    /// Names of the custom jets that policies can use.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom_jets: Vec<String>,
}

impl Capabilities {
    pub fn new(network: Network, service_key: String) -> Self {
        let chain: Chain = network.chain();
        Self {
            profile: chain.profile().into(),
            profile_hash: hex::encode(chain.profile_hash()),
            network,
            service_key,
            custom_jets: Vec::new(),
        }
    }
}

/// `POST contract`: derive a contract, to compare it before funding.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContractRequest {
    pub contract: ContractSpec,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractResponse {
    pub cmr: String,
    pub descriptor: String,
}

/// `POST evaluate` and `POST sign`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransactionRequest {
    pub contract: ContractSpec,
    /// The PSBT or PSET.
    pub transaction: String,
    /// Witnesses by input index. Inputs without one get an empty witness.
    #[serde(default)]
    pub witnesses: BTreeMap<usize, String>,
}

impl TransactionRequest {
    pub fn new(
        contract: ContractSpec,
        transaction: &[u8],
        witnesses: &BTreeMap<usize, Vec<u8>>,
    ) -> Self {
        Self {
            contract,
            transaction: STANDARD.encode(transaction),
            witnesses: witnesses
                .iter()
                .map(|(index, witness)| (*index, STANDARD.encode(witness)))
                .collect(),
        }
    }

    pub fn transaction(&self) -> Result<Vec<u8>> {
        if self.transaction.len() > MAX_TRANSACTION_BYTES.div_ceil(3) * 4 {
            return Err(Error::Transaction(format!(
                "it exceeds {MAX_TRANSACTION_BYTES} bytes"
            )));
        }
        STANDARD
            .decode(&self.transaction)
            .map_err(|error| Error::Transaction(format!("invalid base64: {error}")))
    }

    pub fn witnesses(&self) -> Result<BTreeMap<usize, Vec<u8>>> {
        self.witnesses
            .iter()
            .map(|(index, witness)| {
                let witness = STANDARD.decode(witness).map_err(|error| {
                    Error::Program(format!("witness of input {index}: {error}"))
                })?;
                Ok((*index, witness))
            })
            .collect()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvaluateResponse {
    pub summary: Summary,
    /// Execution cost in milliweight by input index.
    pub costs: BTreeMap<usize, u32>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignResponse {
    pub summary: Summary,
    pub costs: BTreeMap<usize, u32>,
    pub signatures: Vec<InputSignature>,
}

/// A BIP-340 signature for the cooperative leaf of one input.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InputSignature {
    pub input: usize,
    pub public_key: String,
    pub signature: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorResponse {
    pub error: String,
    /// Stable identifier, such as `policy_rejected`.
    pub code: String,
}

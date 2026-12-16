use std::{fmt, str::FromStr};

use serde::{Deserialize, Serialize};
use simplicity::{bitcoin, elements};

use crate::{
    Error, MAX_COST_MILLIWEIGHT, MAX_INPUTS, MAX_OUTPUT_INDEX, MAX_OUTPUTS, contract_error,
};

/// The chain a contract lives on. It selects the profile and the jets.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Chain {
    Bitcoin,
    Liquid,
}

impl Chain {
    /// The profile name, for example `bitcoin-native`.
    pub fn profile(self) -> &'static str {
        match self {
            Self::Bitcoin => "bitcoin-native",
            Self::Liquid => "liquid-native",
        }
    }

    /// Path segment of the service API.
    pub fn name(self) -> &'static str {
        match self {
            Self::Bitcoin => "bitcoin",
            Self::Liquid => "liquid",
        }
    }

    /// The rules that a contract commits to. Changing any of them needs a new version,
    /// because every funded address depends on [`Chain::profile_hash`].
    ///
    /// This is a fixed string, not serialized JSON: Cargo features of other crates can
    /// change the field order of `serde_json`.
    pub fn manifest(self) -> String {
        let jets = match self {
            Self::Bitcoin => "bitcoin",
            Self::Liquid => "elements",
        };
        format!(
            "{{\"profile\":\"{}\",\"version\":1,\"jets\":\"simplicity-lang 0.10.0 {jets}\",\
             \"max_inputs\":{MAX_INPUTS},\"max_outputs\":{MAX_OUTPUTS},\
             \"max_output_index\":{MAX_OUTPUT_INDEX},\
             \"max_cost_milliweight\":{MAX_COST_MILLIWEIGHT}}}",
            self.profile()
        )
    }

    /// SHA256 of the manifest's bytes.
    pub fn profile_hash(self) -> [u8; 32] {
        use simplicity::bitcoin::hashes::{Hash as _, sha256};
        sha256::Hash::hash(self.manifest().as_bytes()).to_byte_array()
    }
}

impl fmt::Display for Chain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Network {
    Bitcoin,
    Testnet,
    Testnet4,
    Signet,
    Regtest,
    Liquid,
    LiquidTestnet,
}

impl Network {
    pub const ALL: [Self; 7] = [
        Self::Bitcoin,
        Self::Testnet,
        Self::Testnet4,
        Self::Signet,
        Self::Regtest,
        Self::Liquid,
        Self::LiquidTestnet,
    ];

    pub fn name(self) -> &'static str {
        match self {
            Self::Bitcoin => "bitcoin",
            Self::Testnet => "testnet",
            Self::Testnet4 => "testnet4",
            Self::Signet => "signet",
            Self::Regtest => "regtest",
            Self::Liquid => "liquid",
            Self::LiquidTestnet => "liquidtestnet",
        }
    }

    pub fn chain(self) -> Chain {
        match self {
            Self::Liquid | Self::LiquidTestnet => Chain::Liquid,
            _ => Chain::Bitcoin,
        }
    }

    pub fn is_mainnet(self) -> bool {
        matches!(self, Self::Bitcoin | Self::Liquid)
    }

    /// The version bytes of extended keys.
    pub fn kind(self) -> bitcoin::NetworkKind {
        match self.is_mainnet() {
            true => bitcoin::NetworkKind::Main,
            false => bitcoin::NetworkKind::Test,
        }
    }

    /// The network of the `bitcoin` crate, or `None` on Liquid.
    pub fn bitcoin(self) -> Option<bitcoin::Network> {
        Some(match self {
            Self::Bitcoin => bitcoin::Network::Bitcoin,
            Self::Testnet => bitcoin::Network::Testnet,
            Self::Testnet4 => bitcoin::Network::Testnet4,
            Self::Signet => bitcoin::Network::Signet,
            Self::Regtest => bitcoin::Network::Regtest,
            Self::Liquid | Self::LiquidTestnet => return None,
        })
    }

    /// The address parameters of the `elements` crate, or `None` on Bitcoin.
    pub fn liquid(self) -> Option<&'static elements::AddressParams> {
        match self {
            Self::Liquid => Some(&elements::AddressParams::LIQUID),
            Self::LiquidTestnet => Some(&elements::AddressParams::LIQUID_TESTNET),
            _ => None,
        }
    }

    /// The asset that pays fees on Liquid.
    pub fn fee_asset(self) -> Option<elements::AssetId> {
        let id = match self {
            Self::Liquid => "6f0279e9ed041c3d710a9f57d0c02928416460c4b722ae3457a11eec381c526d",
            Self::LiquidTestnet => {
                "144c654344aa716d6f3abcc1ca90e5641e4e2a7f633bc09fe3baf64585819a49"
            }
            _ => return None,
        };
        Some(id.parse().expect("constant asset ID"))
    }

    /// Hash of the genesis block, in the byte order that hashing produces.
    pub fn genesis_hash(self) -> [u8; 32] {
        use bitcoin::hashes::Hash as _;
        let displayed = match self {
            Self::Liquid => "1466275836220db2944ca059a3a10ef6fd2ea684b0688d2c379296888a206003",
            Self::LiquidTestnet => {
                "a771da8e52ee6ad581ed1e9a99825e5b3b7992225534eaa2ae23244fe26ab1c1"
            }
            _ => {
                let network = self.bitcoin().expect("every other network is Bitcoin's");
                return bitcoin::blockdata::constants::genesis_block(network)
                    .block_hash()
                    .to_byte_array();
            }
        };
        let hash: elements::BlockHash = displayed.parse().expect("constant block hash");
        hash.to_byte_array()
    }
}

impl fmt::Display for Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl FromStr for Network {
    type Err = Error;

    fn from_str(name: &str) -> Result<Self, Error> {
        Self::ALL
            .into_iter()
            .find(|network| network.name() == name)
            .ok_or_else(|| contract_error(format!("unknown network '{name}'")))
    }
}

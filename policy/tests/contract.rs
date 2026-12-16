//! Contract derivation: independent descriptor libraries, frozen vectors and bad input.

mod common;

use std::str::FromStr;

use common::*;
use simplicity_unchained_policy::{
    Chain, Contract, ContractSpec, Delay, Network, Path, bitcoin, liquid,
};

const UNIT: &str = "fn main() {}";

#[test]
fn bitcoin_addresses_match_the_descriptor_in_miniscript() {
    for delay in [Delay::Blocks(5), Delay::Blocks(144), Delay::Intervals(1000)] {
        let contract = Contract::from_spec(ContractSpec {
            recovery_delay: delay,
            ..spec(Network::Testnet4, UNIT)
        })
        .unwrap();
        let descriptor: miniscript::Descriptor<miniscript::DescriptorPublicKey> =
            contract.descriptor().parse().unwrap();
        descriptor.sanity_check().unwrap();
        assert_eq!(descriptor.to_string(), contract.descriptor());
        let branches = descriptor.into_single_descriptors().unwrap();
        for path in [Path::receive(0), Path::receive(7), Path::change(3)] {
            let expected = branches[usize::from(path.change)]
                .at_derivation_index(path.index)
                .unwrap();
            let output = bitcoin::output(&contract, path).unwrap();
            assert_eq!(output.script_pubkey, expected.script_pubkey());
        }
    }
}

#[test]
fn liquid_addresses_match_the_descriptor_in_elements_miniscript() {
    use elements_miniscript::{Descriptor, DescriptorPublicKey, slip77::MasterBlindingKey};
    let contract = contract(Network::LiquidTestnet, UNIT);
    // elements-miniscript 0.5 can't parse `ct(...)` around an `eltr` with scripts.
    let confidential = contract.descriptor();
    let master = MasterBlindingKey::from_str(&hex::encode(contract.blinding_key().unwrap()));
    let start = format!("ct(slip77({}),", master.as_ref().unwrap());
    let plain = confidential.strip_prefix(&start).unwrap();
    let plain = &plain[..plain.rfind(')').unwrap()];
    let descriptor = Descriptor::<DescriptorPublicKey>::from_str(plain).unwrap();
    assert_eq!(descriptor.to_string().split('#').next(), Some(plain));
    let branches = descriptor.into_single_descriptors().unwrap();
    for path in [Path::receive(0), Path::receive(7), Path::change(3)] {
        let expected = branches[usize::from(path.change)]
            .at_derivation_index(path.index)
            .unwrap();
        let script = liquid::output(&contract, path).unwrap().script_pubkey;
        assert_eq!(script, expected.script_pubkey());
        assert_eq!(
            liquid::blinding_key(&contract, &script).unwrap(),
            master.as_ref().unwrap().blinding_private_key(&script)
        );
    }
}

/// Every funded address depends on these values. Never update them for an existing profile.
#[test]
fn derivation_is_frozen() {
    let hashes = [Chain::Bitcoin, Chain::Liquid].map(|chain| hex::encode(chain.profile_hash()));
    let bitcoin = contract(Network::Testnet4, UNIT);
    let liquid = contract(Network::LiquidTestnet, UNIT);
    let actual = [
        hashes[0].clone(),
        hashes[1].clone(),
        hex::encode(bitcoin.commitment()),
        hex::encode(liquid.commitment()),
        bitcoin::address(&bitcoin, Path::receive(0))
            .unwrap()
            .to_string(),
        bitcoin::address(&bitcoin, Path::change(1))
            .unwrap()
            .to_string(),
        liquid::address(&liquid, Path::receive(0))
            .unwrap()
            .to_string(),
    ];
    let expected = include_str!("frozen.txt").lines().collect::<Vec<_>>();
    assert_eq!(actual.to_vec(), expected, "actual:\n{}", actual.join("\n"));
}

#[test]
fn genesis_hashes_match_the_published_ones() {
    for (network, hash) in [
        (
            Network::Bitcoin,
            "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f",
        ),
        (
            Network::Testnet4,
            "00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043",
        ),
        (
            Network::Liquid,
            "1466275836220db2944ca059a3a10ef6fd2ea684b0688d2c379296888a206003",
        ),
        (
            Network::LiquidTestnet,
            "a771da8e52ee6ad581ed1e9a99825e5b3b7992225534eaa2ae23244fe26ab1c1",
        ),
    ] {
        let mut displayed = network.genesis_hash();
        displayed.reverse();
        assert_eq!(hex::encode(displayed), hash, "{network}");
    }
}

/// Anything that changes who can spend, or under which policy, must change the addresses.
#[test]
fn every_part_of_the_contract_changes_the_service_key() {
    let network = Network::Testnet4;
    let base = spec(network, UNIT);
    let key = |spec: ContractSpec| *Contract::from_spec(spec).unwrap().service_xpub();
    let expected = key(base.clone());
    let variants = [
        ContractSpec {
            program: spec(network, "fn main() { assert!(jet::le_64(jet::fee(), 5)); }").program,
            ..base.clone()
        },
        ContractSpec {
            network: Network::Signet,
            ..base.clone()
        },
        ContractSpec {
            service_key: secret(1).x_only_public_key(&secp()).0.to_string(),
            ..base.clone()
        },
        ContractSpec {
            user_key: account_key(network, 1),
            ..base.clone()
        },
        ContractSpec {
            recovery_key: account_key(network, 1),
            ..base.clone()
        },
        ContractSpec {
            recovery_delay: Delay::Blocks(145),
            ..base.clone()
        },
        ContractSpec {
            recovery_delay: Delay::Intervals(144),
            ..base.clone()
        },
    ];
    for variant in variants {
        assert_ne!(key(variant.clone()), expected, "{variant:?}");
    }
    // The key origin is only a note for signers.
    let without_origin = base.user_key.split_once(']').unwrap().1.to_owned();
    assert_eq!(
        key(ContractSpec {
            user_key: without_origin,
            ..base
        }),
        expected
    );
}

#[test]
fn the_service_derives_the_matching_secret_key() {
    let secp = secp();
    // Both parities of the base key occur among these.
    for byte in 1..20 {
        let contract = Contract::from_spec(ContractSpec {
            service_key: secret(byte).x_only_public_key(&secp).0.to_string(),
            ..spec(Network::Testnet4, UNIT)
        })
        .unwrap();
        contract.service_xpriv(&secret(byte)).unwrap();
        assert!(contract.service_xpriv(&secret(byte + 1)).is_err());
    }
}

#[test]
fn contract_files_round_trip_and_detect_changes() {
    for network in [Network::Testnet4, Network::LiquidTestnet] {
        let contract = contract(network, UNIT);
        let json = contract.to_json();
        assert_eq!(Contract::from_json(&json).unwrap(), contract);
        let other = account_key(network, 1);
        for (from, to) in [
            ("\"format\": 1", "\"format\": 2"),
            (contract.spec().recovery_key.as_str(), other.as_str()),
            ("\"blocks\": 144", "\"blocks\": 143"),
            (contract.cmr().to_string().as_str(), &"00".repeat(32)),
        ] {
            let changed = json.replacen(from, to, 1);
            assert_ne!(changed, json);
            assert!(Contract::from_json(&changed).is_err(), "{from}");
        }
    }
}

#[test]
fn unsafe_or_malformed_contracts_are_rejected() {
    let network = Network::Testnet4;
    let base = spec(network, UNIT);
    let hardened = base.user_key.clone();
    for (broken, reason) in [
        (
            ContractSpec {
                profile: "bitcoin-policy-v1".into(),
                ..base.clone()
            },
            "isn't supported",
        ),
        (
            ContractSpec {
                profile: "liquid-native".into(),
                ..base.clone()
            },
            "isn't supported",
        ),
        (
            ContractSpec {
                recovery_key: hardened,
                ..base.clone()
            },
            "must differ",
        ),
        (
            ContractSpec {
                recovery_delay: Delay::Blocks(0),
                ..base.clone()
            },
            "must not be zero",
        ),
        (
            ContractSpec {
                user_key: account_key(Network::Bitcoin, USER),
                ..base.clone()
            },
            "isn't for testnet4",
        ),
        (
            ContractSpec {
                program: String::new(),
                ..base.clone()
            },
            "empty",
        ),
        (
            ContractSpec {
                service_key: "00".repeat(32),
                ..base.clone()
            },
            "service_key",
        ),
    ] {
        let error = Contract::from_spec(broken).unwrap_err().to_string();
        assert!(error.contains(reason), "{error}");
    }
    // Liquid-only jets don't decode on Bitcoin, and the other way around.
    let liquid = "fn main() { let asset: ExplicitAsset = 0; assert!(jet::eq_64(jet::total_fee(asset), 0)); }";
    let program = compile(Network::LiquidTestnet, liquid).1;
    assert!(simplicity_unchained_policy::program_cmr(Chain::Liquid, &program).is_ok());
    assert!(simplicity_unchained_policy::program_cmr(Chain::Bitcoin, &program).is_err());
}

#[test]
fn sequences_become_delays() {
    for delay in [Delay::Blocks(144), Delay::Intervals(5_063)] {
        assert_eq!(Delay::from_sequence(delay.sequence()), Some(delay));
    }
    assert_eq!(Delay::from_sequence(0xffff_fffd), None);
}

#[test]
fn paths_parse_strictly() {
    assert_eq!("1/5".parse::<Path>().unwrap(), Path::change(5));
    for text in ["", "5", "2/0", "0/5'", "0/1/2", "0/2147483648", "a/b"] {
        assert!(text.parse::<Path>().is_err(), "{text}");
    }
}

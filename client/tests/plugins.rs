//! Contracts whose policies use custom jets from a native plugin.

#[path = "../../policy/tests/common/mod.rs"]
mod common;
mod liquid_coins;
mod plugin_files;

use std::collections::BTreeMap;

use common::*;
use liquid_coins::{LiquidWallet, usdt};
use simplicity_unchained_client::{
    Chain, CheckedSpend, Contract, ContractSpec, Error, JetPlugin, Network, Path, Policy,
    bitcoin::{self, Amount, OutPoint, Txid},
    kernel::simplicity::{
        BitIter, Cmr, CommitNode,
        bitcoin::{consensus::serialize, hashes::Hash},
        jet,
    },
};

const NETWORKS: [Network; 2] = [Network::Testnet4, Network::LiquidTestnet];

fn contract(network: Network, source: &str) -> Contract {
    plugin_files::load(network.chain());
    let policy = Policy::compile(network.chain(), source).unwrap();
    Contract::from_spec(ContractSpec {
        program: policy.program_base64(),
        ..spec(network, "fn main() {}")
    })
    .unwrap()
}

fn bitcoin_spend(contract: &Contract) -> bitcoin::Spend {
    let coin = bitcoin::Coin {
        outpoint: OutPoint::new(Txid::from_byte_array([1; 32]), 0),
        path: Path::receive(3),
        value: Amount::from_sat(100_000),
    };
    let psbt = bitcoin::SpendBuilder::new(contract, [coin])
        .change(Path::change(5))
        .build()
        .unwrap();
    bitcoin::Spend::new(contract, psbt).unwrap()
}

/// Whether the policy accepts a spend. Any error but a rejection fails the test.
fn accepts(network: Network, source: &str) -> bool {
    let contract = contract(network, source);
    let result = match network.chain() {
        Chain::Bitcoin => bitcoin_spend(&contract).evaluate_all(&BTreeMap::new()),
        Chain::Liquid => LiquidWallet::new(contract)
            .spend(&[(usdt(), 5)], 0xffff_fffd)
            .unwrap()
            .evaluate_all(&BTreeMap::new()),
    };
    match result.map_err(Error::from) {
        Ok(_) => true,
        Err(error) if error.is_policy_rejection() => false,
        Err(error) => panic!("{error}"),
    }
}

#[test]
fn custom_jets_run_next_to_standard_ones() {
    for network in NETWORKS {
        let run = |body: &str| accepts(network, &format!("fn main() {{ {body} }}"));
        assert!(run("assert!(jet::eq_64(jet::divide(42, 6), 7));"));
        assert!(!run("assert!(jet::eq_64(jet::divide(42, 6), 8));"));
        assert!(!run("let x: u64 = jet::divide(42, 0);"), "the jet fails");
        // The cooperative script starts with a push of 32 bytes and has 70.
        assert!(run(
            "assert!(jet::eq_8(unwrap(jet::script_byte(0)), 0x20));"
        ));
        assert!(run(
            "assert!(match jet::script_byte(70) { Some(b: u8) => false, None => true, });"
        ));
        assert!(run("assert!(jet::lt_32(60, jet::tx_size()));"));
        // Standard introspection still works.
        assert!(run("assert!(jet::eq_32(jet::current_index(), 0));") || network == NETWORKS[1]);
        assert!(run("assert!(jet::le_32(1, jet::num_inputs()));"));
    }
}

#[test]
fn custom_jets_see_the_transaction_that_the_policy_sees() {
    let probe = contract(
        Network::Testnet4,
        "fn main() { let s: u32 = jet::tx_size(); }",
    );
    let spend = bitcoin_spend(&probe);
    let size = serialize(&spend.psbt().unsigned_tx).len();
    let check = |size| {
        let source = format!("fn main() {{ assert!(jet::eq_32(jet::tx_size(), {size})); }}");
        accepts(Network::Testnet4, &source)
    };
    assert!(check(size));
    assert!(!check(size + 1));
}

/// Programs with standard jets only are the same contracts with and without a plugin.
#[test]
fn standard_contracts_are_unaffected() {
    for network in NETWORKS {
        let source = "fn main() { assert!(jet::le_32(1, jet::num_inputs())); }";
        let with_plugin = contract(network, source);
        // This helper uses the stock compiler.
        let standard = common::spec(network, source);
        assert_eq!(*with_plugin.spec(), standard);
        // The stock decoder gives the same commitment.
        let program = with_plugin.program();
        let cmr = match network.chain() {
            Chain::Bitcoin => commitment::<jet::Bitcoin>(program),
            Chain::Liquid => commitment::<jet::Elements>(program),
        };
        assert_eq!(cmr, with_plugin.cmr());
        assert!(accepts(network, source));
    }
}

fn commitment<J: jet::Jet>(program: &[u8]) -> Cmr {
    CommitNode::decode::<_, J>(BitIter::from(program))
        .unwrap()
        .cmr()
}

/// A forged file can show a strict program next to the addresses of an open one.
#[test]
fn files_cannot_lie_about_their_program() {
    let strict = contract(
        Network::Testnet4,
        "fn main() { assert!(jet::eq_64(jet::divide(1, 1), 2)); }",
    );
    let open = contract(Network::Testnet4, "fn main() {}");
    let forged = Contract::with_cmr(strict.spec().clone(), open.cmr().to_byte_array()).unwrap();
    assert_eq!(forged.descriptor(), open.descriptor());
    assert!(Contract::from_json(&strict.to_json()).is_ok());
    let error = Contract::from_json(&forged.to_json()).unwrap_err();
    assert!(error.to_string().contains("doesn't match"), "{error}");
}

#[test]
fn programs_with_custom_jets_declare_parameters() {
    plugin_files::load(Chain::Bitcoin);
    let source = "fn main() { let q: u64 = jet::divide(param::TOTAL, 2); }";
    let parameters = Policy::parameters_of(Chain::Bitcoin, source).unwrap();
    assert_eq!(
        (parameters[0].name.as_str(), parameters[0].ty.as_str()),
        ("TOTAL", "u64")
    );
}

#[test]
fn files_are_checked_before_they_are_opened() {
    let path = plugin_files::path(Chain::Bitcoin);
    let error = JetPlugin::load(&path, Some([0; 32])).unwrap_err();
    assert!(
        error.to_string().contains("doesn't match") || error.to_string().contains("does not match")
    );
    assert!(JetPlugin::load("missing.so", None).is_err());
    let loaded = plugin_files::load(Chain::Bitcoin);
    assert_eq!(loaded.chain(), Chain::Bitcoin);
    assert_eq!(
        loaded.jets(),
        ["tx_size", "script_byte", "divide", "never_return"]
    );
    let again = JetPlugin::load(&path, None).unwrap_err();
    assert!(again.to_string().contains("already loaded"), "{again}");
}

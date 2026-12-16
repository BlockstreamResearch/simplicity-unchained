//! What applications do: BDK owns the contract's addresses, coins, change and signatures, and the
//! SDK adds the service's.

mod bitcoin_coins;
#[path = "../../policy/tests/common/mod.rs"]
mod common;

use std::collections::BTreeMap;

use bitcoin_coins::BitcoinWallet;
use common::*;
use simplicity_unchained_client::{
    CheckedSpend as _, Contract, ContractSpec, Delay, Network, Path, Rules,
    bitcoin::{
        self, Amount, FeeRate, Psbt, ScriptBuf, Spend,
        bdk_wallet::{KeychainKind, coin_selection::LargestFirstCoinSelection},
    },
};

const NETWORK: Network = Network::Testnet4;
const WAIT: Delay = Delay::Blocks(144);

fn contract() -> Contract {
    let policy = Rules::new(NETWORK).limit(150_000).wait(WAIT).compile();
    Contract::from_spec(ContractSpec {
        program: policy.unwrap().program_base64(),
        ..spec(NETWORK, "fn main() {}")
    })
    .unwrap()
}

fn pay(wallet: &mut BitcoinWallet, value: u64) -> Psbt {
    let mut builder = wallet
        .wallet
        .build_tx()
        .coin_selection(LargestFirstCoinSelection);
    builder
        .set_condition(bitcoin::with_service(Some(WAIT)))
        .fee_rate(FeeRate::from_sat_per_vb_u32(2))
        .add_recipient(ScriptBuf::new_op_return([]), Amount::from_sat(value));
    let mut psbt = builder.finish().unwrap();
    let key = master(NETWORK, USER);
    psbt.sign(&key, wallet.wallet.secp_ctx()).unwrap();
    psbt
}

#[test]
fn addresses_are_the_same() {
    let contract = contract();
    let wallet = BitcoinWallet::new(contract.clone(), &[]).wallet;
    for index in [0, 1, 2, 1_000] {
        for (keychain, path) in [
            (KeychainKind::External, Path::receive(index)),
            (KeychainKind::Internal, Path::change(index)),
        ] {
            let expected = bitcoin::address(&contract, path).unwrap();
            assert_eq!(wallet.peek_address(keychain, index).address, expected);
        }
    }
    let liquid = common::contract(Network::LiquidTestnet, "fn main() {}");
    assert!(bitcoin::wallet(&liquid).is_err());
}

#[test]
fn the_service_signs_what_bdk_built_and_signed() {
    let coins = [(Path::receive(0), 100_000), (Path::change(3), 100_000)];
    let mut wallet = BitcoinWallet::new(contract(), &coins);

    let over = pay(&mut wallet, 150_000);
    let over = Spend::new(&wallet.contract, over).unwrap();
    assert!(over.evaluate_all(&BTreeMap::new()).is_err());

    let psbt = pay(&mut wallet, 149_000);
    assert_eq!(psbt.inputs.len(), 2);
    let mut unfinished = psbt.clone();
    let outcome = wallet.wallet.try_finalize_psbt(&mut unfinished).unwrap();
    assert!(!outcome.is_finalized(), "the service must sign too");

    let mut spend = Spend::new(&wallet.contract, psbt).unwrap();
    spend.evaluate_all(&BTreeMap::new()).unwrap();
    for input in spend.own_inputs() {
        assert!(spend.signature(input.index, input.keys.user).is_some());
    }
    // Stands in for `Cosigner::cosign`.
    sign(&wallet.contract, &mut spend);
    let tx = spend.transaction().unwrap();
    let mut psbt = spend.psbt().clone();
    let outcome = wallet.wallet.try_finalize_psbt(&mut psbt).unwrap();
    assert!(outcome.is_finalized(), "BDK can finalize too");
    assert_eq!(psbt.extract_tx().unwrap(), tx);
}

/// Anyone can send small coins, and a transaction can only spend a few.
#[test]
fn small_coins_do_not_get_in_the_way() {
    let coins: Vec<_> = (0..40)
        .map(|index| {
            (
                Path::receive(index),
                if index < 38 { 1_000 } else { 50_000 },
            )
        })
        .collect();
    let mut wallet = BitcoinWallet::new(contract(), &coins);
    assert_eq!(pay(&mut wallet, 10_000).inputs.len(), 1);
    assert_eq!(pay(&mut wallet, 60_000).inputs.len(), 2);
}

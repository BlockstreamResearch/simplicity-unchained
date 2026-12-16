//! Measures the heaviest admissible request. Run in release mode:
//! `cargo test --release -p simplicity-unchained-client --test heaviest -- --ignored --nocapture`

#[path = "../../policy/tests/common/mod.rs"]
mod common;
mod liquid_coins;

use std::{collections::BTreeMap, time::Instant};

use common::*;
use liquid_coins::{LiquidWallet, usdt};
use simplicity_unchained_client::{
    CheckedSpend, Contract, ContractSpec, Delay, MAX_OUTPUTS, Network, Path, Rules,
    kernel::simplicity::elements::encode::serialize,
    liquid::{Coin, OutPoint, Spend as LiquidSpend, SpendBuilder},
};

#[test]
#[ignore = "a measurement"]
fn many_confidential_inputs_and_outputs() {
    let network = Network::LiquidTestnet;
    let policy = Rules::new(network)
        .limit(1_000_000)
        .limit_asset(usdt(), 1_000_000_000)
        .wait(Delay::Blocks(1))
        .slots(32)
        .compile()
        .unwrap();
    let contract = Contract::from_spec(ContractSpec {
        program: policy.program_base64(),
        ..spec(network, "fn main() {}")
    })
    .unwrap();
    let wallet = LiquidWallet::new(contract);
    for inputs in [8, 16, 32] {
        let coins = (0..inputs).map(|index| {
            let coin = &wallet.coins[index % 2];
            Coin {
                outpoint: OutPoint::new(coin.outpoint.txid, index as u32),
                ..coin.clone()
            }
        });
        // Two change outputs and the fee.
        let payments = inputs.min(MAX_OUTPUTS) - 3;
        let pset = (0..payments)
            .fold(
                SpendBuilder::new(&wallet.contract, coins)
                    .change(Path::change(0))
                    .sequence(1),
                |builder, _| builder.pay(&LiquidWallet::payee(42), usdt(), 1_000),
            )
            .build()
            .unwrap();
        let bytes = serialize(&pset);
        let started = Instant::now();
        let contract = Contract::from_spec(wallet.contract.spec().clone()).unwrap();
        let spend = LiquidSpend::from_bytes(&contract, &bytes).unwrap();
        let checked = started.elapsed();
        let costs = spend.evaluate_all(&BTreeMap::new()).unwrap();
        println!(
            "{inputs} inputs and outputs: {} KiB, checks {checked:?}, with policy {:?}, cost {}",
            bytes.len() / 1024,
            started.elapsed(),
            costs[&0],
        );
    }
}

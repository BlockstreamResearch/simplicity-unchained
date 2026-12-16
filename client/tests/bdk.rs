//! A stock BDK wallet owns a contract: addresses, coins, change, user signatures. The SDK only
//! talks to the service and finalizes.

#[path = "../../policy/tests/common/mod.rs"]
mod common;

use std::collections::BTreeMap;

use bdk_wallet::{
    KeychainKind, SignOptions, Wallet,
    bitcoin::{
        Amount, BlockHash, FeeRate, OutPoint, ScriptBuf, Transaction, TxIn, TxOut, Txid,
        absolute::LockTime, consensus::serialize, hashes::Hash, transaction::Version,
    },
    chain::{BlockId, ConfirmationBlockTime},
    test_utils::{insert_anchor, insert_checkpoint, insert_tx},
};
use common::*;
use simplicity_unchained_client::{
    CheckedSpend as _, Contract, ContractSpec, Delay, Network, Path, Rules,
    bitcoin::{self, Spend},
};

const NETWORK: Network = Network::Testnet4;

/// The contract's descriptor with the user's private key, so that BDK signs.
fn wallet(contract: &Contract) -> Wallet {
    let public = contract.user_key().1.to_string();
    let descriptor = contract.descriptor();
    let descriptor = descriptor.split('#').next().unwrap();
    let signing = descriptor.replace(&public, &account(NETWORK, USER).to_string());
    assert_ne!(signing, descriptor);
    let branch = |change: &str| signing.replace("<0;1>", change);
    Wallet::create(branch("0"), branch("1"))
        .network(bdk_wallet::bitcoin::Network::Testnet4)
        .create_wallet_no_persist()
        .unwrap()
}

fn fund(wallet: &mut Wallet, value: u64) -> Transaction {
    let height = 1_000;
    let block = BlockId {
        height,
        hash: BlockHash::from_byte_array([5; 32]),
    };
    insert_checkpoint(wallet, block);
    insert_checkpoint(
        wallet,
        BlockId {
            height: height + 200,
            hash: BlockHash::from_byte_array([6; 32]),
        },
    );
    let address = wallet.reveal_next_address(KeychainKind::External);
    let tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::new(Txid::from_byte_array([address.index as u8 + 1; 32]), 0),
            ..Default::default()
        }],
        output: vec![TxOut {
            value: Amount::from_sat(value),
            script_pubkey: address.script_pubkey(),
        }],
    };
    insert_tx(wallet, tx.clone());
    insert_anchor(
        wallet,
        tx.compute_txid(),
        ConfirmationBlockTime {
            block_id: block,
            confirmation_time: 1,
        },
    );
    tx
}

#[test]
#[allow(deprecated)]
fn bdk_wallet_spends_from_two_addresses_with_a_rate_limit() {
    let wait = Delay::Blocks(144);
    let policy = Rules::new(NETWORK)
        .limit(150_000)
        .wait(wait)
        .compile()
        .unwrap();
    let contract = Contract::from_spec(ContractSpec {
        program: policy.program_base64(),
        recovery_delay: Delay::Blocks(4_320),
        ..spec(NETWORK, "fn main() {}")
    })
    .unwrap();
    let mut wallet = wallet(&contract);
    for index in 0..3 {
        assert_eq!(
            wallet.peek_address(KeychainKind::External, index).address,
            bitcoin::address(&contract, Path::receive(index)).unwrap()
        );
        assert_eq!(
            wallet.peek_address(KeychainKind::Internal, index).address,
            bitcoin::address(&contract, Path::change(index)).unwrap()
        );
    }
    let parents = [fund(&mut wallet, 100_000), fund(&mut wallet, 100_000)];

    let build = |wallet: &mut Wallet, pay: u64| {
        // The cooperative script is the second way to spend, after the unspendable key.
        let path = |keychain| {
            let policy = wallet.policies(keychain).unwrap().unwrap();
            BTreeMap::from([(policy.id, vec![1])])
        };
        let (external, internal) = (path(KeychainKind::External), path(KeychainKind::Internal));
        let mut builder = wallet.build_tx();
        builder
            .policy_path(external, KeychainKind::External)
            .policy_path(internal, KeychainKind::Internal)
            .fee_rate(FeeRate::from_sat_per_vb(2).unwrap())
            .set_exact_sequence(bdk_wallet::bitcoin::Sequence(wait.sequence()))
            .add_recipient(ScriptBuf::new_op_return([]), Amount::from_sat(pay));
        builder.finish().unwrap()
    };

    let over = Spend::new(&contract, build(&mut wallet, 150_000)).unwrap();
    assert!(over.evaluate_all(&BTreeMap::new()).is_err());

    let mut psbt = build(&mut wallet, 149_000);
    assert_eq!(psbt.inputs.len(), 2);
    assert!(
        !wallet.sign(&mut psbt, SignOptions::default()).unwrap(),
        "the service must sign too"
    );
    let mut spend = Spend::new(&contract, psbt.clone()).unwrap();
    assert!(
        spend
            .summary()
            .outputs
            .iter()
            .any(|output| output.path.is_some_and(|path| path.change))
    );
    spend.evaluate_all(&BTreeMap::new()).unwrap();
    for input in spend.own_inputs().to_vec() {
        assert!(
            spend.signature(input.index, input.keys.user).is_some(),
            "BDK signed"
        );
    }
    // Stands in for `Cosigner::cosign`.
    sign(&contract, &mut spend);

    let tx = spend.transaction().unwrap();
    let spent: Vec<_> = tx
        .input
        .iter()
        .map(|input| {
            let parent = parents
                .iter()
                .find(|tx| tx.compute_txid() == input.previous_output.txid)
                .unwrap();
            parent.output[0].clone()
        })
        .collect();
    let utxos: Vec<_> = spent
        .iter()
        .map(|output| bitcoinconsensus::Utxo {
            script_pubkey: output.script_pubkey.as_bytes().as_ptr(),
            script_pubkey_len: output.script_pubkey.len() as u32,
            value: output.value.to_sat() as i64,
        })
        .collect();
    for (index, output) in spent.iter().enumerate() {
        bitcoinconsensus::verify_with_flags(
            output.script_pubkey.as_bytes(),
            output.value.to_sat(),
            &serialize(&tx),
            Some(&utxos),
            index,
            bitcoinconsensus::VERIFY_ALL_PRE_TAPROOT | bitcoinconsensus::VERIFY_TAPROOT,
        )
        .unwrap();
    }
    // BDK can also finalize by itself once the service signed.
    let mut psbt = spend.psbt().clone();
    assert!(
        wallet
            .finalize_psbt(&mut psbt, SignOptions::default())
            .unwrap()
    );
    assert_eq!(psbt.extract_tx().unwrap().compute_txid(), tx.compute_txid());
}

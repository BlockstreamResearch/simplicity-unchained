//! `bitcoin-native` transactions, including the attacks that the checks must stop.

mod common;

use std::collections::BTreeMap;

use common::*;
use simplicity_unchained_policy::{
    CheckedSpend as _, Contract, Delay, Digest, Error, MAX_INPUTS, MAX_OUTPUT_INDEX, Network, Path,
    bitcoin::{ContractOutput, Spend, output},
    simplicity::bitcoin::{
        Amount, OutPoint, Psbt, ScriptBuf, Sequence, TapSighashType, Transaction, TxIn, TxOut,
        Txid, Witness,
        absolute::LockTime,
        bip32::{ChildNumber, DerivationPath},
        consensus::{deserialize, serialize},
        hashes::Hash,
        key::TapTweak,
        psbt::PsbtSighashType,
        secp256k1::Message,
        sighash::{Prevouts, SighashCache},
        taproot,
        transaction::Version,
    },
};

/// At most 100,000 sats leave the contract, counting the fee.
const CAP: &str = r#"
fn not(bit: bool) -> bool { <u1>::into(jet::complement_1(<bool>::into(bit))) }
fn add(a: u64, b: u64) -> u64 {
    let (carry, sum): (bool, u64) = jet::add_64(a, b);
    assert!(not(carry));
    sum
}
fn own(hash: Option<u256>) -> bool { jet::eq_256(unwrap(hash), jet::current_script_hash()) }
fn input(i: u32, sum: u64) -> u64 {
    match jet::input_value(i) {
        Some(value: u64) => match own(jet::input_script_hash(i)) { true => add(sum, value), false => sum, },
        None => sum,
    }
}
fn output(i: u32, sum: u64) -> u64 {
    match jet::output_value(i) {
        Some(value: u64) => match own(jet::output_script_hash(i)) { true => add(sum, value), false => sum, },
        None => sum,
    }
}
fn main() {
    assert!(jet::le_32(jet::num_inputs(), 4));
    assert!(jet::le_32(jet::num_outputs(), 4));
    let spent: u64 = input(3, input(2, input(1, input(0, 0))));
    let back: u64 = output(3, output(2, output(1, output(0, 0))));
    let (borrow, debit): (bool, u64) = jet::subtract_64(spent, back);
    assert!(not(borrow));
    assert!(jet::le_64(debit, 100000));
}
"#;
const NETWORK: Network = Network::Testnet4;

/// Who owns a coin and how the PSBT describes it.
enum Coin {
    Contract(Path),
    /// A contract coin without its key origins.
    Hidden(Path),
    Outside(ScriptBuf),
}

fn outside_key(byte: u8) -> simplicity_unchained_policy::simplicity::bitcoin::key::Keypair {
    secret(byte).keypair(&secp())
}

fn outside_taproot(byte: u8) -> ScriptBuf {
    let secp = secp();
    ScriptBuf::new_p2tr(&secp, outside_key(byte).x_only_public_key().0, None)
}

fn hint(
    contract: &Contract,
    target: &ContractOutput,
) -> (
    Vec<taproot::TapLeafHash>,
    (
        simplicity_unchained_policy::simplicity::bitcoin::bip32::Fingerprint,
        DerivationPath,
    ),
) {
    let (fingerprint, account) = contract.user_key().0.clone().unwrap();
    let path = account.extend([
        ChildNumber::from_normal_idx(target.keys.path.change.into()).unwrap(),
        ChildNumber::from_normal_idx(target.keys.path.index).unwrap(),
    ]);
    (vec![target.cooperative.hash], (fingerprint, path))
}

fn psbt(contract: &Contract, coins: &[(Coin, u64)], outputs: &[(Coin, u64)]) -> Psbt {
    let script = |coin: &Coin| match coin {
        Coin::Contract(path) | Coin::Hidden(path) => output(contract, *path).unwrap().script_pubkey,
        Coin::Outside(script) => script.clone(),
    };
    let tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: (0..coins.len())
            .map(|index| TxIn {
                previous_output: OutPoint::new(Txid::from_byte_array([index as u8 + 1; 32]), 0),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                ..Default::default()
            })
            .collect(),
        output: outputs
            .iter()
            .map(|(coin, value)| TxOut {
                value: Amount::from_sat(*value),
                script_pubkey: script(coin),
            })
            .collect(),
    };
    let mut psbt = Psbt::from_unsigned_tx(tx).unwrap();
    for (map, (coin, value)) in psbt.inputs.iter_mut().zip(coins) {
        map.witness_utxo = Some(TxOut {
            value: Amount::from_sat(*value),
            script_pubkey: script(coin),
        });
        if let Coin::Contract(path) = coin {
            let target = output(contract, *path).unwrap();
            map.tap_key_origins
                .insert(target.keys.user, hint(contract, &target));
        }
    }
    for (map, (coin, _)) in psbt.outputs.iter_mut().zip(outputs) {
        if let Coin::Contract(path) = coin {
            let target = output(contract, *path).unwrap();
            map.tap_key_origins
                .insert(target.keys.user, hint(contract, &target));
        }
    }
    psbt
}

fn prevouts(psbt: &Psbt) -> Vec<TxOut> {
    psbt.inputs
        .iter()
        .map(|input| input.witness_utxo.clone().unwrap())
        .collect()
}

/// Signs an outside Taproot input by key path.
fn sign_outside(psbt: &mut Psbt, index: usize, byte: u8, sighash_type: TapSighashType) {
    let secp = secp();
    let prevouts = prevouts(psbt);
    let hash = SighashCache::new(&psbt.unsigned_tx)
        .taproot_key_spend_signature_hash(index, &Prevouts::All(&prevouts), sighash_type)
        .unwrap();
    let key = outside_key(byte).tap_tweak(&secp, None).to_keypair();
    psbt.inputs[index].tap_key_sig = Some(taproot::Signature {
        signature: secp.sign_schnorr(&Message::from_digest(hash.to_byte_array()), &key),
        sighash_type,
    });
}

fn evaluate(spend: &Spend) -> Result<BTreeMap<usize, u32>, Error> {
    spend.evaluate_all(&BTreeMap::new())
}

/// Bitcoin Core's script interpreter.
fn consensus_verify(tx: &Transaction, spent: &[TxOut]) -> Result<(), bitcoinconsensus::Error> {
    let utxos: Vec<_> = spent
        .iter()
        .map(|output| bitcoinconsensus::Utxo {
            script_pubkey: output.script_pubkey.as_bytes().as_ptr(),
            script_pubkey_len: output.script_pubkey.len() as u32,
            value: output.value.to_sat() as i64,
        })
        .collect();
    let flags = bitcoinconsensus::VERIFY_ALL_PRE_TAPROOT | bitcoinconsensus::VERIFY_TAPROOT;
    spent.iter().enumerate().try_for_each(|(index, output)| {
        bitcoinconsensus::verify_with_flags(
            output.script_pubkey.as_bytes(),
            output.value.to_sat(),
            &serialize(tx),
            Some(&utxos),
            index,
            flags,
        )
    })
}

fn rejected(result: Result<BTreeMap<usize, u32>, Error>) -> bool {
    matches!(result, Err(Error::Rejected { .. }))
}

#[test]
fn coins_from_several_addresses_are_spent_together() {
    let contract = contract(NETWORK, CAP);
    let coins = || {
        [
            (Coin::Contract(Path::receive(0)), 600_000),
            (Coin::Contract(Path::receive(5)), 300_000),
            (Coin::Contract(Path::change(2)), 100_000),
        ]
    };
    let spend = |pay| {
        let outputs = [
            (Coin::Outside(outside_taproot(42)), pay),
            (Coin::Contract(Path::change(3)), 999_000 - pay),
        ];
        Spend::new(&contract, psbt(&contract, &coins(), &outputs)).unwrap()
    };
    let mut accepted = spend(99_000);
    assert_eq!(evaluate(&accepted).unwrap().len(), 3);
    let summary = accepted.summary();
    assert_eq!(summary.fee, 1_000);
    assert_eq!(summary.inputs[1].path, Some(Path::receive(5)));
    assert_eq!(
        summary.outputs.iter().map(|o| o.path).collect::<Vec<_>>(),
        [None, Some(Path::change(3))]
    );
    assert!(rejected(evaluate(&spend(99_001))));

    assert!(accepted.finalize().is_err(), "signatures are missing");
    sign(&contract, &mut accepted);
    let tx: Transaction = deserialize(&accepted.finalize().unwrap()).unwrap();
    assert_eq!(tx.compute_txid().to_string(), accepted.summary().txid);
    consensus_verify(&tx, &prevouts(accepted.psbt())).unwrap();
}

#[test]
fn contract_coins_cannot_be_hidden_as_outside_inputs() {
    let contract = contract(NETWORK, CAP);
    let (a, b) = (Path::receive(1), Path::receive(2));
    let payment = || [(Coin::Outside(outside_taproot(42)), 190_000)];
    let both = [(Coin::Contract(a), 100_000), (Coin::Contract(b), 100_000)];
    let honest = Spend::new(&contract, psbt(&contract, &both, &payment())).unwrap();
    assert!(rejected(evaluate(&honest)));

    // Each request alone would look like a 100,000 sat debit.
    for hidden in [0, 1] {
        let coins = [a, b].map(|path| match [a, b][hidden] == path {
            true => (Coin::Hidden(path), 100_000),
            false => (Coin::Contract(path), 100_000),
        });
        let mut attack = psbt(&contract, &coins, &payment());
        let error = Spend::new(&contract, attack.clone()).err().unwrap();
        assert!(error.to_string().contains("isn't recognized"), "{error}");
        // A signature by another key doesn't help.
        sign_outside(&mut attack, hidden, 50, TapSighashType::Default);
        assert!(Spend::new(&contract, attack.clone()).is_err());
        let signature = attack.inputs[hidden].tap_key_sig.take().unwrap();
        attack.inputs[hidden].final_script_witness = Some(Witness::p2tr_key_spend(&signature));
        assert!(Spend::new(&contract, attack).is_err());
    }
    // The first address is recognized without a hint.
    let first = [(Coin::Hidden(Path::receive(0)), 100_000), both_second(b)];
    let spend = Spend::new(&contract, psbt(&contract, &first, &payment())).unwrap();
    assert_eq!(spend.own_inputs().len(), 2);
}

fn both_second(path: Path) -> (Coin, u64) {
    (Coin::Contract(path), 100_000)
}

#[test]
fn outside_inputs_can_join_and_are_not_counted() {
    let contract = contract(NETWORK, CAP);
    let p2wpkh = ScriptBuf::new_p2wpkh(
        &simplicity_unchained_policy::simplicity::bitcoin::CompressedPublicKey(
            outside_key(50).public_key(),
        )
        .wpubkey_hash(),
    );
    // The outside coins pay the fee and 400,000 of the payment.
    let coins = [
        (Coin::Contract(Path::receive(1)), 500_000),
        (Coin::Outside(p2wpkh), 300_000),
        (Coin::Outside(outside_taproot(50)), 101_000),
    ];
    let outputs = [
        (Coin::Outside(outside_taproot(42)), 500_000),
        (Coin::Contract(Path::change(0)), 400_000),
    ];
    let unsigned = psbt(&contract, &coins, &outputs);
    assert!(Spend::new(&contract, unsigned.clone()).is_err());
    for sighash_type in [TapSighashType::Default, TapSighashType::All] {
        let mut signed = unsigned.clone();
        sign_outside(&mut signed, 2, 50, sighash_type);
        let spend = Spend::new(&contract, signed).unwrap();
        assert_eq!(spend.own_inputs().len(), 1);
        assert_eq!(evaluate(&spend).unwrap().len(), 1);
    }
    // A signature that lets others change the transaction isn't accepted.
    for sighash_type in [TapSighashType::None, TapSighashType::AllPlusAnyoneCanPay] {
        let mut signed = unsigned.clone();
        sign_outside(&mut signed, 2, 50, sighash_type);
        assert!(Spend::new(&contract, signed).is_err());
    }
}

#[test]
fn false_change_claims_are_not_believed() {
    let contract = contract(NETWORK, CAP);
    let coins = [(Coin::Contract(Path::receive(1)), 1_000_000)];
    let outputs = [(Coin::Outside(outside_taproot(42)), 999_000)];
    let mut claim = psbt(&contract, &coins, &outputs);
    let target = output(&contract, Path::change(0)).unwrap();
    claim.outputs[0]
        .tap_key_origins
        .insert(target.keys.user, hint(&contract, &target));
    let spend = Spend::new(&contract, claim).unwrap();
    assert_eq!(spend.summary().outputs[0].path, None);
    assert!(rejected(evaluate(&spend)));

    // Same user key, policy and service, but the attacker's recovery key.
    let stolen = Contract::from_spec(simplicity_unchained_policy::ContractSpec {
        recovery_key: account_key(NETWORK, 66),
        ..contract.spec().clone()
    })
    .unwrap();
    let theirs = output(&stolen, Path::change(0)).unwrap();
    let outputs = [(Coin::Outside(theirs.script_pubkey.clone()), 999_000)];
    let mut claim = psbt(&contract, &coins, &outputs);
    claim.outputs[0]
        .tap_key_origins
        .insert(theirs.keys.user, hint(&stolen, &theirs));
    let spend = Spend::new(&contract, claim).unwrap();
    assert!(rejected(evaluate(&spend)));
}

/// No search would find coins at a very high address.
#[test]
fn change_must_be_at_a_low_address() {
    let contract = contract(NETWORK, CAP);
    let coins = [(Coin::Contract(Path::receive(1)), 1_000_000)];
    for (index, counts) in [(MAX_OUTPUT_INDEX - 1, true), (MAX_OUTPUT_INDEX, false)] {
        let path = Path::change(index);
        let outputs = [(Coin::Contract(path), 999_000)];
        let spend = Spend::new(&contract, psbt(&contract, &coins, &outputs)).unwrap();
        assert_eq!(spend.summary().outputs[0].path, counts.then_some(path));
        assert_eq!(rejected(evaluate(&spend)), !counts);
    }
}

#[test]
fn false_amounts_only_give_invalid_signatures() {
    let contract = contract(NETWORK, CAP);
    let coins = [(Coin::Contract(Path::receive(1)), 100_000)];
    let outputs = [(Coin::Outside(outside_taproot(42)), 99_000)];
    let mut spend = Spend::new(&contract, psbt(&contract, &coins, &outputs)).unwrap();
    evaluate(&spend).unwrap();
    sign(&contract, &mut spend);
    let tx: Transaction = deserialize(&spend.finalize().unwrap()).unwrap();
    // The coin is really worth 1,000,000, so the rest would be a fee.
    let mut real = prevouts(spend.psbt());
    real[0].value = Amount::from_sat(1_000_000);
    assert!(consensus_verify(&tx, &real).is_err());
}

#[test]
fn malformed_transactions_are_rejected() {
    let contract = contract(NETWORK, CAP);
    let coins = [
        (Coin::Contract(Path::receive(1)), 50_000),
        (Coin::Contract(Path::receive(2)), 50_000),
    ];
    let outputs = [(Coin::Outside(outside_taproot(42)), 99_000)];
    let valid = psbt(&contract, &coins, &outputs);
    Spend::new(&contract, valid.clone()).unwrap();
    type Change = fn(&mut Psbt);
    let changes: [(&str, Change); 11] = [
        ("version", |p| p.unsigned_tx.version = Version::ONE),
        ("duplicate", |p| {
            p.unsigned_tx.input[1].previous_output = p.unsigned_tx.input[0].previous_output
        }),
        ("outputs exceed", |p| {
            p.unsigned_tx.output[0].value = Amount::from_sat(100_001)
        }),
        ("21 million", |p| {
            p.inputs[0].witness_utxo.as_mut().unwrap().value = Amount::MAX
        }),
        ("witness_utxo is missing", |p| {
            p.inputs[1].witness_utxo = None
        }),
        ("already finalized", |p| {
            p.inputs[0].final_script_witness = Some(Witness::from_slice(&[[0; 64]]))
        }),
        ("SIGHASH_DEFAULT", |p| {
            p.inputs[0].sighash_type = Some(PsbtSighashType::from(TapSighashType::None))
        }),
        ("maps", |p| drop(p.outputs.pop())),
        ("another transaction", |p| {
            p.inputs[0].non_witness_utxo = Some(p.unsigned_tx.clone())
        }),
        ("has a signature", |p| {
            p.unsigned_tx.input[0].witness = Witness::from_slice(&[[0; 64]])
        }),
        ("1 to 32", |p| {
            let output = p.unsigned_tx.output[0].clone();
            p.unsigned_tx.output = vec![output; 33];
        }),
    ];
    for (reason, change) in changes {
        let mut broken = valid.clone();
        change(&mut broken);
        let error = Spend::new(&contract, broken).err().unwrap().to_string();
        assert!(error.contains(reason), "{reason}: {error}");
    }
    let outside = [(Coin::Outside(outside_taproot(50)), 100_000)];
    let mut none = psbt(&contract, &outside, &outputs);
    sign_outside(&mut none, 0, 50, TapSighashType::Default);
    let error = Spend::new(&contract, none).err().unwrap().to_string();
    assert!(error.contains("no input spends"), "{error}");
}

#[test]
fn wallets_can_attach_parent_transactions() {
    let contract = contract(NETWORK, CAP);
    let coins = [(Coin::Contract(Path::receive(1)), 100_000)];
    let outputs = [(Coin::Outside(outside_taproot(42)), 99_000)];
    let mut spend = psbt(&contract, &coins, &outputs);
    let parent = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn::default()],
        output: prevouts(&spend),
    };
    spend.unsigned_tx.input[0].previous_output = OutPoint::new(parent.compute_txid(), 0);
    spend.inputs[0].non_witness_utxo = Some(parent);
    Spend::new(&contract, spend.clone()).unwrap();
    let real = spend.inputs[0].witness_utxo.take();
    Spend::new(&contract, spend.clone()).unwrap();
    spend.inputs[0].witness_utxo = real.map(|output| TxOut {
        value: Amount::from_sat(1),
        ..output
    });
    assert!(Spend::new(&contract, spend).is_err());
}

#[test]
fn approval_digests_bind_the_transaction_and_the_contract() {
    let contract = contract(NETWORK, CAP);
    let coins = || {
        [
            (Coin::Contract(Path::receive(1)), 50_000),
            (Coin::Contract(Path::receive(2)), 50_000),
        ]
    };
    let spend = |contract: &Contract, value| {
        let outputs = [(Coin::Outside(outside_taproot(42)), value)];
        Spend::new(contract, psbt(contract, &coins(), &outputs)).unwrap()
    };
    let digest = |spend: &Spend, input, digest| spend.digest(input, digest).unwrap();
    let base = spend(&contract, 99_000);
    assert_eq!(
        digest(&base, 0, Digest::Transaction),
        digest(&base, 1, Digest::Transaction)
    );
    assert_ne!(
        digest(&base, 0, Digest::Input),
        digest(&base, 1, Digest::Input)
    );
    let other_contract = Contract::from_spec(simplicity_unchained_policy::ContractSpec {
        recovery_delay: Delay::Blocks(145),
        ..contract.spec().clone()
    })
    .unwrap();
    for other in [spend(&contract, 98_999), spend(&other_contract, 99_000)] {
        for kind in [Digest::Input, Digest::Transaction] {
            assert_ne!(digest(&other, 0, kind), digest(&base, 0, kind));
        }
    }
}

#[test]
fn signatures_are_checked_when_added_and_merged() {
    let contract = contract(NETWORK, CAP);
    let coins = [(Coin::Contract(Path::receive(1)), 100_000)];
    let outputs = [(Coin::Outside(outside_taproot(42)), 99_000)];
    let unsigned = psbt(&contract, &coins, &outputs);
    let mut signed = Spend::new(&contract, unsigned.clone()).unwrap();
    sign(&contract, &mut signed);
    let keys = signed.own_inputs()[0].keys.clone();
    let signature = signed.signature(0, keys.user).unwrap();

    let mut spend = Spend::new(&contract, unsigned.clone()).unwrap();
    assert!(spend.add_signature(0, keys.service, signature).is_err());
    assert!(spend.add_signature(0, keys.recovery, signature).is_err());
    assert!(spend.add_signature(1, keys.user, signature).is_err());
    spend.merge(signed.psbt()).unwrap();
    assert_eq!(spend.finalize().unwrap(), signed.finalize().unwrap());

    let mut changed = signed.psbt().clone();
    changed.unsigned_tx.output[0].value = Amount::from_sat(98_000);
    let mut spend = Spend::new(&contract, unsigned).unwrap();
    assert!(spend.merge(&changed).is_err());
}

#[test]
fn recovery_works_alone_after_the_delay() {
    let secp = secp();
    for delay in [Delay::Blocks(144), Delay::Intervals(300), Delay::Blocks(3)] {
        let contract = Contract::from_spec(simplicity_unchained_policy::ContractSpec {
            recovery_delay: delay,
            ..spec(NETWORK, CAP)
        })
        .unwrap();
        let path = Path::receive(4);
        let target = output(&contract, path).unwrap();
        let coin = TxOut {
            value: Amount::from_sat(1_000_000),
            script_pubkey: target.script_pubkey.clone(),
        };
        let key = account(NETWORK, RECOVERY)
            .derive_priv(
                &secp,
                &[
                    ChildNumber::from_normal_idx(0).unwrap(),
                    ChildNumber::from_normal_idx(4).unwrap(),
                ],
            )
            .unwrap()
            .to_keypair(&secp);
        let verify = |sequence| {
            let mut tx = Transaction {
                version: Version::TWO,
                lock_time: LockTime::ZERO,
                input: vec![TxIn {
                    sequence: Sequence(sequence),
                    ..Default::default()
                }],
                output: vec![TxOut {
                    value: Amount::from_sat(999_000),
                    script_pubkey: outside_taproot(42),
                }],
            };
            let hash = SighashCache::new(&tx)
                .taproot_script_spend_signature_hash(
                    0,
                    &Prevouts::All(std::slice::from_ref(&coin)),
                    target.recovery.hash,
                    TapSighashType::Default,
                )
                .unwrap();
            let signature = secp.sign_schnorr(&Message::from_digest(hash.to_byte_array()), &key);
            tx.input[0].witness = Witness::from_slice(&[
                signature.as_ref().as_slice(),
                target.recovery.script.as_bytes(),
                &target.recovery.control_block.serialize(),
            ]);
            consensus_verify(&tx, std::slice::from_ref(&coin))
        };
        verify(delay.sequence()).unwrap();
        assert!(verify(delay.sequence() - 1).is_err());
        assert!(verify(0xffff_ffff).is_err());
    }
}

#[test]
fn programs_and_witnesses_are_checked() {
    let contract = contract(NETWORK, CAP);
    let coins = [(Coin::Contract(Path::receive(1)), 100_000)];
    let outputs = [(Coin::Outside(outside_taproot(42)), 99_000)];
    let unsigned = psbt(&contract, &coins, &outputs);
    let spend = Spend::new(&contract, unsigned.clone()).unwrap();
    assert!(matches!(
        spend.evaluate(0, &[1, 2, 3]),
        Err(Error::Program(_))
    ));
    assert!(spend.evaluate(1, &[]).is_err());
    assert!(spend.evaluate_all(&BTreeMap::from([(1, vec![])])).is_err());
    // A contract built for a wrong commitment has other addresses, and the engine notices.
    let wrong = Contract::with_cmr(contract.spec().clone(), [1; 32]).unwrap();
    assert_ne!(wrong.descriptor(), contract.descriptor());
    let coins = [(Coin::Contract(Path::receive(1)), 100_000)];
    let spend = Spend::new(&wrong, psbt(&wrong, &coins, &outputs)).unwrap();
    assert!(matches!(spend.evaluate(0, &[]), Err(Error::Program(_))));
}

#[test]
fn the_largest_transaction_stays_within_the_cost_limit() {
    let contract = contract(
        NETWORK,
        "fn main() { assert!(jet::le_64(jet::fee(), 1000)); }",
    );
    let coins: Vec<_> = (0..MAX_INPUTS as u32)
        .map(|index| (Coin::Contract(Path::receive(index + 1)), 10_000))
        .collect();
    let outputs = [(Coin::Outside(outside_taproot(42)), 319_000)];
    let mut spend = Spend::new(&contract, psbt(&contract, &coins, &outputs)).unwrap();
    assert_eq!(evaluate(&spend).unwrap().len(), MAX_INPUTS);
    sign(&contract, &mut spend);
    let tx: Transaction = deserialize(&spend.finalize().unwrap()).unwrap();
    consensus_verify(&tx, &prevouts(spend.psbt())).unwrap();
}

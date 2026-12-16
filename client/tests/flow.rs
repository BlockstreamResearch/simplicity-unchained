//! Complete co-signing flows, dishonest services, attacks on Liquid and recovery.

#[path = "../../policy/tests/common/mod.rs"]
mod common;
mod liquid_coins;

use std::collections::BTreeMap;

use common::*;
use liquid_coins::{LiquidWallet, usdt};
use simplicity_unchained_client::{
    AccountKey, CheckedSpend, Contract, CosignRequest, Delay, Error, Network, Path,
    api::{Capabilities, ContractResponse, InputSignature, SignResponse},
    bitcoin::{self, Amount, OutPoint, Transaction, TxOut, Txid},
    check_capabilities, check_contract,
    kernel::simplicity::{
        bitcoin::{
            Address, KnownHrp, bip32::ChildNumber, consensus::serialize, hashes::Hash,
            secp256k1::Message,
        },
        elements,
    },
    liquid,
};

const POLICY: &str = "fn main() { assert!(jet::le_64(jet::fee(), 5000)); }";
const LIQUID_POLICY: &str = "fn main() {
    let lbtc: ExplicitAsset = 0x499a818545f6bae39fc03b637f2a4e1e64e590cac1bc3a6f6d71aa4443654c14;
    assert!(jet::le_64(jet::total_fee(lbtc), 5000));
}";
const NONE: BTreeMap<usize, Vec<u8>> = BTreeMap::new();

fn user(network: Network) -> AccountKey {
    AccountKey::from_seed(&[USER; 32], network, ACCOUNT).unwrap()
}

fn recovery(network: Network) -> AccountKey {
    AccountKey::from_seed(&[RECOVERY; 32], network, ACCOUNT).unwrap()
}

fn payee() -> Address {
    let key = secret(42).x_only_public_key(&secp()).0;
    Address::p2tr(&secp(), key, None, KnownHrp::Testnets)
}

fn coins() -> Vec<bitcoin::Coin> {
    [(Path::receive(1), 60_000), (Path::change(7), 40_000)]
        .into_iter()
        .enumerate()
        .map(|(index, (path, value))| bitcoin::Coin {
            outpoint: OutPoint::new(Txid::from_byte_array([index as u8 + 1; 32]), 1),
            path,
            value: Amount::from_sat(value),
        })
        .collect()
}

fn bitcoin_spend(contract: &Contract) -> bitcoin::Spend {
    let psbt = bitcoin::SpendBuilder::new(contract, coins())
        .pay(&payee(), Amount::from_sat(30_000))
        .change(Path::change(8))
        .fee_rate(bitcoin::FeeRate::from_sat_per_vb(3).unwrap())
        .build()
        .unwrap();
    bitcoin::Spend::new(contract, psbt).unwrap()
}

/// An honest service's answer.
fn respond(contract: &Contract, spend: &impl CheckedSpend) -> SignResponse {
    let secp = secp();
    let service = contract.service_xpriv(&secret(SERVICE)).unwrap();
    SignResponse {
        summary: spend.summary().clone(),
        costs: spend.evaluate_all(&NONE).unwrap(),
        signatures: spend
            .own_inputs()
            .iter()
            .map(|input| {
                let path = [u32::from(input.keys.path.change), input.keys.path.index]
                    .map(|index| ChildNumber::Normal { index });
                let key = service.derive_priv(&secp, &path).unwrap().to_keypair(&secp);
                let message = Message::from_digest(spend.sighash(input.index).unwrap());
                InputSignature {
                    input: input.index,
                    public_key: key.x_only_public_key().0.to_string(),
                    signature: secp.sign_schnorr(&message, &key).to_string(),
                }
            })
            .collect(),
    }
}

fn cosign<S: CheckedSpend>(contract: &Contract, spend: S) -> S {
    let response = serde_json::to_vec(&respond(contract, &spend)).unwrap();
    CosignRequest::new(contract, spend, &NONE)
        .unwrap()
        .finish(200, &response)
        .unwrap()
}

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

fn spent(contract: &Contract) -> Vec<TxOut> {
    coins()
        .iter()
        .map(|coin| TxOut {
            value: coin.value,
            script_pubkey: bitcoin::output(contract, coin.path).unwrap().script_pubkey,
        })
        .collect()
}

#[test]
fn bitcoin_from_contract_to_transaction() {
    let contract = contract(Network::Testnet4, POLICY);
    let mut spend = cosign(&contract, bitcoin_spend(&contract));
    assert!(spend.finalize().is_err());
    user(Network::Testnet4).sign(&mut spend).unwrap();
    let tx = spend.transaction().unwrap();
    consensus_verify(&tx, &spent(&contract)).unwrap();
    // The builder's fee is exact.
    let fee = spend.summary().fee;
    assert_eq!(fee, tx.weight().to_wu().div_ceil(4) * 3);
    assert!(tx.weight().to_wu() * 3 <= fee * 4);
    assert_eq!(spend.summary().outputs[1].path, Some(Path::change(8)));
    // The recovery key isn't the user's.
    let mut spend = bitcoin_spend(&contract);
    assert!(recovery(Network::Testnet4).sign(&mut spend).is_err());
}

#[test]
fn bitcoin_recovery_needs_no_service() {
    let contract = contract(Network::Testnet4, POLICY);
    let builder = || {
        bitcoin::SpendBuilder::new(&contract, coins())
            .pay(&payee(), Amount::from_sat(99_000))
            .fee_rate(bitcoin::FeeRate::from_sat_per_vb(3).unwrap())
    };
    let tx = builder().recover(&recovery(Network::Testnet4)).unwrap();
    consensus_verify(&tx, &spent(&contract)).unwrap();
    assert_eq!(tx.input[0].sequence.0, Delay::Blocks(144).sequence());
    assert!(builder().recover(&user(Network::Testnet4)).is_err());
}

#[test]
fn bitcoin_builder_reports_mistakes() {
    let contract = contract(Network::Testnet4, POLICY);
    let builder = || bitcoin::SpendBuilder::new(&contract, coins());
    let sats = Amount::from_sat;
    assert!(matches!(
        builder().pay(&payee(), sats(99_999)).build(),
        Err(Error::InsufficientFunds { .. })
    ));
    for (builder, reason) in [
        (builder().pay(&payee(), sats(100)), "dust"),
        (builder().pay(&payee(), sats(20_000)), "left over"),
        (builder(), "add a payment"),
        (bitcoin::SpendBuilder::new(&contract, []), "at least one"),
    ] {
        let error = builder.build().unwrap_err().to_string();
        assert!(error.contains(reason), "{error}");
    }
    // Change below the dust limit goes to the fee.
    let psbt = builder()
        .pay(&payee(), sats(99_600))
        .change(Path::change(0))
        .build()
        .unwrap();
    assert_eq!(psbt.unsigned_tx.output.len(), 1);
}

#[test]
fn dishonest_services_are_caught() {
    let contract = contract(Network::Testnet4, POLICY);
    let finish = |change: &dyn Fn(&mut SignResponse)| {
        let spend = bitcoin_spend(&contract);
        let mut response = respond(&contract, &spend);
        change(&mut response);
        CosignRequest::new(&contract, spend, &NONE)
            .unwrap()
            .finish(200, &serde_json::to_vec(&response).unwrap())
    };
    finish(&|_| ()).unwrap();
    let changes: [&dyn Fn(&mut SignResponse); 6] = [
        &|r| r.summary.fee += 1,
        &|r| r.summary.outputs[0].path = Some(Path::change(0)),
        &|r| *r.costs.get_mut(&0).unwrap() += 1,
        &|r| drop(r.signatures.pop()),
        &|r| r.signatures[0].signature = r.signatures[1].signature.clone(),
        &|r| r.signatures[0].signature = "00".into(),
    ];
    for (number, change) in changes.iter().enumerate() {
        assert!(
            matches!(finish(change), Err(Error::Untrusted(_))),
            "change {number}"
        );
    }
    let failed = |status, body: &[u8]| {
        CosignRequest::new(&contract, bitcoin_spend(&contract), &NONE)
            .unwrap()
            .finish(status, body)
            .err()
            .unwrap()
    };
    let rejected = failed(422, br#"{"error":"no","code":"policy_rejected"}"#);
    assert!(rejected.is_policy_rejection());
    assert!(matches!(
        failed(502, b"<html>"),
        Error::Service {
            status: 502,
            code: None,
            ..
        }
    ));
    assert!(matches!(failed(200, b"<html>"), Error::Transport(_)));

    // The policy refuses locally, so nothing is sent.
    let expensive = bitcoin::SpendBuilder::new(&contract, coins())
        .pay(&payee(), Amount::from_sat(94_000))
        .build()
        .unwrap();
    let spend = bitcoin::Spend::new(&contract, expensive).unwrap();
    let error = CosignRequest::new(&contract, spend, &NONE).err().unwrap();
    assert!(error.is_policy_rejection());
}

#[test]
fn services_are_checked_before_funding() {
    let contract = contract(Network::Testnet4, POLICY);
    let key = contract.service_key().to_string();
    let check = |capabilities: &Capabilities| {
        check_capabilities(&contract, 200, &serde_json::to_vec(capabilities).unwrap())
    };
    let honest = Capabilities::new(Network::Testnet4, key.clone());
    check(&honest).unwrap();
    for other in [
        Capabilities::new(Network::Signet, key),
        Capabilities::new(Network::Testnet4, "11".repeat(32)),
        Capabilities {
            profile_hash: "00".repeat(32),
            ..honest.clone()
        },
    ] {
        assert!(matches!(check(&other), Err(Error::Untrusted(_))));
    }
    let derived = ContractResponse {
        cmr: contract.cmr().to_string(),
        descriptor: contract.descriptor(),
    };
    let check = |response: &ContractResponse| {
        check_contract(&contract, 200, &serde_json::to_vec(response).unwrap())
    };
    check(&derived).unwrap();
    let other = ContractResponse {
        descriptor: derived.descriptor.replace("144", "143"),
        ..derived
    };
    assert!(matches!(check(&other), Err(Error::Untrusted(_))));
}

#[test]
fn liquid_from_contract_to_transaction() {
    use elements_miniscript::psbt::PsbtExt;

    let wallet = LiquidWallet::new(contract(Network::LiquidTestnet, LIQUID_POLICY));
    let spend = wallet.spend(&[(usdt(), 250_000)], 0xffff_fffd).unwrap();
    let summary = spend.summary().clone();
    // Payment, change of both assets, fee.
    let values: Vec<_> = summary.outputs.iter().map(|o| (o.value, o.path)).collect();
    assert_eq!(values.len(), 4);
    assert_eq!(values[0], (250_000, None));
    assert!(
        values.contains(&(750_000, Some(Path::change(5)))),
        "{values:?}"
    );
    let mut spend = cosign(&wallet.contract, spend);
    user(Network::LiquidTestnet).sign(&mut spend).unwrap();
    let tx = spend.transaction().unwrap();
    let vsize = tx.weight().div_ceil(4) as u64;
    assert!(
        summary.fee * 10 >= vsize,
        "{} sat for {vsize} vB",
        summary.fee
    );
    assert!(summary.fee * 10 < vsize * 103 / 100 + 10);

    // An independent finalizer, which also runs a script interpreter, agrees.
    let mut pset = spend.pset().clone();
    let genesis = elements::BlockHash::from_byte_array(Network::LiquidTestnet.genesis_hash());
    pset.finalize_mut(&elements::secp256k1_zkp::Secp256k1::new(), genesis)
        .unwrap();
    let finalized = pset.extract_tx().unwrap();
    for (ours, theirs) in tx.input.iter().zip(&finalized.input) {
        assert_eq!(ours.witness.script_witness, theirs.witness.script_witness);
    }
}

#[test]
fn liquid_recovery_needs_no_service() {
    use elements::{
        SchnorrSig, SchnorrSighashType,
        sighash::{Prevouts, SighashCache},
        taproot::{ControlBlock, LeafVersion, TapLeafHash},
    };
    let wallet = LiquidWallet::new(contract(Network::LiquidTestnet, LIQUID_POLICY));
    let builder = || {
        liquid::SpendBuilder::new(&wallet.contract, wallet.coins.clone())
            .pay(&LiquidWallet::payee(42), usdt(), 1_000_000)
            .change(Path::change(0))
    };
    let tx = builder()
        .recover(&recovery(Network::LiquidTestnet))
        .unwrap();
    assert!(builder().recover(&user(Network::LiquidTestnet)).is_err());
    let prevouts: Vec<_> = wallet
        .coins
        .iter()
        .map(|coin| coin.output.clone())
        .collect();
    let genesis = elements::BlockHash::from_byte_array(Network::LiquidTestnet.genesis_hash());
    let secp = secp();
    tx.verify_tx_amt_proofs(&elements::secp256k1_zkp::Secp256k1::new(), &prevouts)
        .unwrap();
    for (index, input) in tx.input.iter().enumerate() {
        assert_eq!(input.sequence.0, 144);
        let [signature, script, control] = &input.witness.script_witness.to_vec()[..] else {
            panic!("unexpected witness");
        };
        let script = elements::Script::from(script.clone());
        let control = ControlBlock::from_slice(control).unwrap();
        let key =
            simplicity_unchained_client::kernel::simplicity::bitcoin::XOnlyPublicKey::from_slice(
                &prevouts[index].script_pubkey.as_bytes()[2..],
            )
            .unwrap();
        let output_key = elements::schnorr::TweakedPublicKey::new(key);
        assert!(control.verify_taproot_commitment(&secp, &output_key, &script));
        let hash = SighashCache::new(&tx)
            .taproot_script_spend_signature_hash(
                index,
                &Prevouts::All(&prevouts),
                TapLeafHash::from_script(&script, LeafVersion::default()),
                SchnorrSighashType::Default,
                genesis,
            )
            .unwrap();
        let recovery = liquid::output(&wallet.contract, wallet.coins[index].path)
            .unwrap()
            .keys
            .recovery;
        secp.verify_schnorr(
            &SchnorrSig::from_slice(signature).unwrap().sig,
            &Message::from_digest(hash.to_byte_array()),
            &recovery,
        )
        .unwrap();
    }
}

#[test]
fn liquid_disclosures_must_be_complete_and_true() {
    let wallet = LiquidWallet::new(contract(Network::LiquidTestnet, LIQUID_POLICY));
    let valid = wallet
        .pset(&[0, 1], &[(usdt(), 250_000)], 0xffff_fffd)
        .unwrap();
    let check = |pset| liquid::Spend::new(&wallet.contract, pset);
    check(valid.clone()).unwrap();
    let lbtc = Network::LiquidTestnet.fee_asset().unwrap();
    type Change = fn(&mut liquid::Pset, liquid::AssetId);
    let changes: [(&str, Change); 14] = [
        ("input amount", |p, _| p.inputs_mut()[0].amount = Some(1)),
        ("input asset", |p, lbtc| {
            p.inputs_mut()[0].asset = Some(lbtc)
        }),
        ("input amount proof", |p, _| {
            p.inputs_mut()[0].blind_value_proof = None
        }),
        ("input asset proof", |p, _| {
            p.inputs_mut()[0].blind_asset_proof = None
        }),
        ("another input's proof", |p, _| {
            p.inputs_mut()[0].blind_value_proof = p.inputs()[1].blind_value_proof.clone()
        }),
        ("no input amount", |p, _| p.inputs_mut()[0].amount = None),
        ("output amount", |p, _| p.outputs_mut()[0].amount = Some(1)),
        ("output asset", |p, lbtc| {
            p.outputs_mut()[0].asset = Some(lbtc)
        }),
        ("output amount proof", |p, _| {
            p.outputs_mut()[0].blind_value_proof = None
        }),
        ("output asset proof", |p, _| {
            p.outputs_mut()[0].blind_asset_proof = None
        }),
        ("output range proof", |p, _| {
            p.outputs_mut()[0].value_rangeproof = None
        }),
        ("output surjection proof", |p, _| {
            p.outputs_mut()[0].asset_surjection_proof = None
        }),
        ("maximum amount", |p, _| {
            p.inputs_mut()[0].amount = Some(u64::MAX)
        }),
        ("spent output", |p, _| p.inputs_mut()[1].witness_utxo = None),
    ];
    for (name, change) in changes {
        let mut broken = valid.clone();
        change(&mut broken, lbtc);
        assert!(check(broken).is_err(), "{name}");
    }
}

#[test]
fn liquid_contract_coins_cannot_be_hidden() {
    let wallet = LiquidWallet::new(contract(Network::LiquidTestnet, LIQUID_POLICY));
    let mut pset = wallet
        .pset(&[0, 1], &[(usdt(), 250_000)], 0xffff_fffd)
        .unwrap();
    // The first coin is at address 0/3. The second is at 0/0, which needs no hint.
    pset.inputs_mut()[1].tap_key_origins.clear();
    let spend = liquid::Spend::new(&wallet.contract, pset.clone()).unwrap();
    assert_eq!(spend.own_inputs().len(), 2);
    pset.inputs_mut()[0].tap_key_origins.clear();
    let error = liquid::Spend::new(&wallet.contract, pset).err().unwrap();
    assert!(error.to_string().contains("isn't recognized"), "{error}");
}

#[test]
fn liquid_change_is_only_recognized_at_contract_addresses() {
    let wallet = LiquidWallet::new(contract(Network::LiquidTestnet, LIQUID_POLICY));
    let mut pset = wallet
        .pset(&[0, 1], &[(usdt(), 250_000)], 0xffff_fffd)
        .unwrap();
    // Claim that the payment is change.
    let claim = pset.outputs()[1].tap_key_origins.clone();
    assert!(!claim.is_empty());
    pset.outputs_mut()[0].tap_key_origins = claim;
    let spend = liquid::Spend::new(&wallet.contract, pset).unwrap();
    assert_eq!(spend.summary().outputs[0].path, None);
}

#[test]
fn liquid_builder_reports_mistakes() {
    let wallet = LiquidWallet::new(contract(Network::LiquidTestnet, LIQUID_POLICY));
    // USDT alone can't pay the fee.
    let error = wallet.pset(&[0], &[(usdt(), 5)], 0).unwrap_err();
    assert!(
        matches!(&error, Error::InsufficientFunds { asset, available: 0, .. }
        if *asset == Network::LiquidTestnet.fee_asset().unwrap().to_string())
    );
    let error = wallet.pset(&[0, 1], &[(usdt(), 1_000_001)], 0).unwrap_err();
    assert!(matches!(error, Error::InsufficientFunds { .. }));
    let no_change = liquid::SpendBuilder::new(&wallet.contract, wallet.coins.clone())
        .pay(&LiquidWallet::payee(42), usdt(), 5)
        .build()
        .unwrap_err();
    assert!(no_change.to_string().contains("change address"));
}

/// Someone with the user key must not be able to make the coins unspendable for everyone else.
#[test]
fn liquid_change_must_be_blinded_for_the_contract() {
    let wallet = LiquidWallet::new(contract(Network::LiquidTestnet, LIQUID_POLICY));
    let lbtc = Network::LiquidTestnet.fee_asset().unwrap();
    let own = |path| liquid::address(&wallet.contract, path).unwrap();
    let (first, second) = (own(Path::receive(0)), own(Path::receive(0)));
    let attacker = LiquidWallet::payee(66).blinding_pubkey;
    let check = |asset_key, lbtc_key| {
        let pset = wallet.attack(&[
            (first.script_pubkey(), usdt(), 1_000_000, asset_key),
            (second.script_pubkey(), lbtc, 99_500, lbtc_key),
            (elements::Script::new(), lbtc, 500, None),
        ]);
        liquid::Spend::new(&wallet.contract, pset).map(|_| ())
    };
    let good = first.blinding_pubkey;
    check(good, good).unwrap();
    check(good, None).unwrap();
    for (asset_key, lbtc_key) in [(attacker, good), (good, attacker), (attacker, attacker)] {
        let error = check(asset_key, lbtc_key).unwrap_err().to_string();
        assert!(error.contains("can't unblind"), "{error}");
    }
}

/// The sender writes the blinding factors that the owner reads, and could write wrong ones.
#[test]
fn liquid_change_must_reveal_the_right_blinding_factors() {
    use elements::{
        RangeProofMessage,
        confidential::{Asset, AssetBlindingFactor, RangeProof, Value},
        secp256k1_zkp::{Secp256k1, rand::rngs::OsRng},
    };
    let wallet = LiquidWallet::new(contract(Network::LiquidTestnet, LIQUID_POLICY));
    let valid = wallet
        .pset(&[0, 1], &[(usdt(), 250_000)], 0xffff_fffd)
        .unwrap();
    let transaction = valid.extract_tx().unwrap();
    let zkp = Secp256k1::new();
    let mut forged = 0;
    for (index, change) in transaction.output.iter().enumerate() {
        let key = liquid::blinding_key(&wallet.contract, &change.script_pubkey).unwrap();
        let Ok(secrets) = change.unblind(&zkp, key) else {
            continue;
        };
        let (Asset::Confidential(generator), Value::Confidential(commitment)) =
            (change.asset, change.value)
        else {
            panic!("the change is confidential");
        };
        for factor in [secrets.asset_bf, AssetBlindingFactor::new(&mut OsRng)] {
            let message = RangeProofMessage::new(secrets.asset, factor).to_byte_array();
            let proof = RangeProof::new(
                &zkp,
                1,
                commitment,
                secrets.value,
                secrets.value_bf.into_inner(),
                &message,
                change.script_pubkey.as_bytes(),
                change.nonce.shared_secret(&key).unwrap(),
                0,
                52,
                generator,
            )
            .unwrap();
            let mut pset = valid.clone();
            pset.outputs_mut()[index].value_rangeproof = Some(proof);
            let result = liquid::Spend::new(&wallet.contract, pset);
            assert_eq!(result.is_ok(), factor == secrets.asset_bf);
        }
        forged += 1;
    }
    assert_eq!(forged, 2);
}

/// Such outputs burn coins and look like the fee to a policy.
#[test]
fn liquid_only_the_fee_may_have_an_empty_script() {
    let wallet = LiquidWallet::new(contract(Network::LiquidTestnet, LIQUID_POLICY));
    let lbtc = Network::LiquidTestnet.fee_asset().unwrap();
    let own = liquid::address(&wallet.contract, Path::receive(0)).unwrap();
    for key in [LiquidWallet::payee(66).blinding_pubkey, None] {
        let pset = wallet.attack(&[
            (own.script_pubkey(), lbtc, 99_500, own.blinding_pubkey),
            (elements::Script::new(), usdt(), 1_000_000, key),
            (elements::Script::new(), lbtc, 500, None),
        ]);
        assert!(liquid::Spend::new(&wallet.contract, pset).is_err());
    }
}

#[test]
fn liquid_approvals_cover_the_blinding() {
    use elements::{
        RangeProofMessage,
        confidential::RangeProof,
        secp256k1_zkp::{Secp256k1, SecretKey, rand::rngs::OsRng},
    };
    use simplicity_unchained_client::{ApprovalRequest, Digest};
    let wallet = LiquidWallet::new(contract(Network::LiquidTestnet, LIQUID_POLICY));
    let alice = LiquidWallet::payee(42);
    let honest = wallet
        .pset(&[0, 1], &[(usdt(), 250_000)], 0xffff_fffd)
        .unwrap();
    let digests = |pset: &liquid::Pset| {
        let spend = liquid::Spend::new(&wallet.contract, pset.clone()).unwrap();
        // Nobody can check who is able to unblind, so the summary claims nothing about it.
        let shown = spend.summary().outputs[0].address.clone().unwrap();
        assert_eq!(shown, alice.to_unconfidential().to_string());
        [Digest::Transaction, Digest::Input].map(|digest| spend.digest(0, digest).unwrap())
    };
    let approved = digests(&honest);
    assert_eq!(approved, digests(&honest));

    // The same commitments and nonce, but Alice can't rewind the new proof.
    let zkp = Secp256k1::new();
    let output = honest.extract_tx().unwrap().output[0].clone();
    let secrets = output.unblind(&zkp, secret(42)).unwrap();
    let proof = RangeProof::new(
        &zkp,
        1,
        output.value.commitment().unwrap(),
        secrets.value,
        secrets.value_bf.into_inner(),
        &RangeProofMessage::new(secrets.asset, secrets.asset_bf).to_byte_array(),
        output.script_pubkey.as_bytes(),
        SecretKey::new(&mut OsRng),
        0,
        52,
        output.asset.commitment().unwrap(),
    );
    let mut forged = honest.clone();
    forged.outputs_mut()[0].value_rangeproof = Some(proof.unwrap());
    for (before, after) in approved.iter().zip(digests(&forged)) {
        assert_ne!(*before, after);
    }

    // Whoever sees a request must not be able to derive the contract's blinding key.
    let spend = liquid::Spend::new(&wallet.contract, honest).unwrap();
    let request = ApprovalRequest::new(&wallet.contract, &spend, 0, Digest::Transaction);
    let request = serde_json::to_string(&request).unwrap();
    assert!(!request.contains(&hex::encode(wallet.contract.commitment())));
}

/// Anyone can send a coin like this, and nobody can prove its asset to the service.
#[test]
fn liquid_coins_without_an_asset_blinding_factor_block_nothing() {
    use elements::{
        LockTime, TxIn, TxOut,
        confidential::{AssetBlindingFactor, ValueBlindingFactor},
        secp256k1_zkp::{Secp256k1, SecretKey, rand::rngs::OsRng},
    };
    let wallet = LiquidWallet::new(contract(Network::LiquidTestnet, LIQUID_POLICY));
    let zkp = Secp256k1::new();
    let secrets = |asset_bf, value| {
        let value_bf = ValueBlindingFactor::new(&mut OsRng);
        elements::TxOutSecrets::new(usdt(), asset_bf, value, value_bf)
    };
    let address = liquid::address(&wallet.contract, Path::receive(0)).unwrap();
    let output = TxOut::with_txout_secrets(
        &mut OsRng,
        &zkp,
        address.script_pubkey(),
        address.blinding_pubkey.unwrap(),
        SecretKey::new(&mut OsRng),
        secrets(AssetBlindingFactor::zero(), 2_000_000),
        &[secrets(AssetBlindingFactor::new(&mut OsRng), 2_000_000)],
    )
    .unwrap();
    assert!(output.asset.is_confidential());
    let transaction = liquid::Transaction {
        version: 2,
        lock_time: LockTime::ZERO,
        input: vec![TxIn::default()],
        output: vec![output],
    };
    let outpoint = liquid::OutPoint::new(transaction.txid(), 0);
    let odd =
        liquid::Coin::new(&wallet.contract, &transaction, outpoint, Path::receive(0)).unwrap();
    let coins: Vec<_> = wallet.coins.iter().cloned().chain([odd]).collect();

    let to = LiquidWallet::payee(42);
    let recovered = liquid::SpendBuilder::new(&wallet.contract, coins.clone())
        .rest_to(&to)
        .recover(&recovery(Network::LiquidTestnet))
        .unwrap();
    assert_eq!(recovered.input.len(), 3);
    // It's the largest coin, but can't be co-signed.
    let pset = liquid::SpendBuilder::select(&wallet.contract, coins)
        .pay(&to, usdt(), 1_000)
        .change(Path::change(0))
        .build()
        .unwrap();
    assert_eq!(pset.inputs().len(), 2);
    liquid::Spend::new(&wallet.contract, pset).unwrap();
}

#[test]
fn builders_refuse_change_that_does_not_count() {
    use simplicity_unchained_client::kernel::MAX_OUTPUT_INDEX;
    let contract = contract(Network::Testnet4, POLICY);
    let bitcoin = |index| {
        bitcoin::SpendBuilder::new(&contract, coins())
            .change(Path::change(index))
            .build()
    };
    bitcoin(MAX_OUTPUT_INDEX - 1).unwrap();
    assert!(bitcoin(MAX_OUTPUT_INDEX).is_err());
    // Two assets need two addresses.
    let wallet = LiquidWallet::new(self::contract(Network::LiquidTestnet, LIQUID_POLICY));
    let liquid = |index| {
        liquid::SpendBuilder::new(&wallet.contract, wallet.coins.clone())
            .change(Path::change(index))
            .build()
    };
    liquid(MAX_OUTPUT_INDEX - 2).unwrap();
    assert!(liquid(MAX_OUTPUT_INDEX - 1).is_err());
}

/// Whoever recovers may no longer have the custom jets.
#[test]
fn recovery_never_reads_the_program() {
    use simplicity_unchained_client::{Chain, ContractSpec};
    for network in [Network::Testnet4, Network::LiquidTestnet] {
        // Like a program with custom jets, this can't be decoded.
        let spec = ContractSpec {
            program: "////".into(),
            ..spec(network, "fn main() {}")
        };
        let original = Contract::with_cmr(spec, [7; 32]).unwrap();
        let json = original.to_json();
        assert!(Contract::from_json(&json).is_err());
        let contract = Contract::from_json_for_recovery(&json).unwrap();
        assert_eq!(contract.descriptor(), original.descriptor());
        assert!(Contract::from_json_for_recovery(&json.replace("144", "143")).is_err());
        match network.chain() {
            Chain::Bitcoin => {
                bitcoin::SpendBuilder::new(&contract, coins())
                    .rest_to(&payee())
                    .recover(&recovery(network))
                    .unwrap();
                assert!(bitcoin_spend(&contract).evaluate_all(&NONE).is_err());
            }
            Chain::Liquid => {
                let wallet = LiquidWallet::new(contract);
                liquid::SpendBuilder::new(&wallet.contract, wallet.coins.clone())
                    .rest_to(&LiquidWallet::payee(42))
                    .recover(&recovery(network))
                    .unwrap();
                let spend = wallet.spend(&[(usdt(), 5)], 0xffff_fffd).unwrap();
                assert!(spend.evaluate_all(&NONE).is_err());
            }
        }
    }
}

/// With the user's signature, the service could broadcast a transaction that it refused.
#[test]
fn requests_hold_no_signatures() {
    let contract = contract(Network::Testnet4, POLICY);
    let mut spend = bitcoin_spend(&contract);
    user(Network::Testnet4).sign(&mut spend).unwrap();
    assert!(!spend.psbt().inputs[0].tap_script_sigs.is_empty());
    let request = CosignRequest::new(&contract, spend, &NONE).unwrap();
    let sent: simplicity_unchained_client::api::TransactionRequest =
        serde_json::from_str(request.body()).unwrap();
    let sent = bitcoin::Psbt::deserialize(&sent.transaction().unwrap()).unwrap();
    assert!(sent.inputs.iter().all(|i| i.tap_script_sigs.is_empty()));
}

#[test]
fn builders_select_only_the_coins_they_need() {
    let contract = contract(Network::Testnet4, POLICY);
    // Dust that anyone could send, more than one transaction can spend.
    let coins: Vec<_> = (0..40u8)
        .map(|index| bitcoin::Coin {
            outpoint: OutPoint::new(Txid::from_byte_array([index + 1; 32]), 0),
            path: Path::receive(index.into()),
            value: Amount::from_sat(if index >= 38 { 50_000 } else { 330 }),
        })
        .collect();
    let inputs = |value| {
        bitcoin::SpendBuilder::select(&contract, coins.clone())
            .pay(&payee(), Amount::from_sat(value))
            .change(Path::change(0))
            .build()
            .map(|psbt| psbt.inputs.len())
    };
    assert_eq!(inputs(10_000).unwrap(), 1);
    assert_eq!(inputs(60_000).unwrap(), 2);
    assert!(matches!(
        inputs(200_000),
        Err(Error::InsufficientFunds { .. })
    ));

    let wallet = LiquidWallet::new(self::contract(Network::LiquidTestnet, LIQUID_POLICY));
    let lbtc = Network::LiquidTestnet.fee_asset().unwrap();
    for (asset, expected) in [(lbtc, 1), (usdt(), 2)] {
        let pset = liquid::SpendBuilder::select(&wallet.contract, wallet.coins.clone())
            .pay(&LiquidWallet::payee(42), asset, 1_000)
            .change(Path::change(0))
            .build()
            .unwrap();
        assert_eq!(pset.inputs().len(), expected);
    }
}

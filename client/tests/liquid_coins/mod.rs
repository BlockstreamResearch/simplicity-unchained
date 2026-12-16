#![allow(dead_code)]

//! A contract with one confidential USDT coin and one confidential L-BTC coin.

use std::collections::HashMap;

use simplicity_unchained_client::{
    Contract, Network, Path, Result,
    kernel::simplicity::{
        bitcoin::secp256k1::{Secp256k1, SecretKey},
        elements::{
            self, LockTime, TxIn,
            confidential::{Asset, AssetBlindingFactor, Nonce, Value, ValueBlindingFactor},
            secp256k1_zkp::{self, PublicKey, rand::rngs::OsRng},
        },
    },
    liquid::{
        Address, AssetId, Coin, OutPoint, Pset, Script, Spend, SpendBuilder, Transaction, TxOut,
        TxOutSecrets, Txid, address,
    },
};

pub fn usdt() -> AssetId {
    "b612eb46313a2cd6ebabd8b7a8eed5696e29898b87a43bff41c94f51acef9d73"
        .parse()
        .unwrap()
}

pub struct LiquidWallet {
    pub contract: Contract,
    pub coins: Vec<Coin>,
    pub funding: Transaction,
}

impl LiquidWallet {
    pub fn new(contract: Contract) -> Self {
        let lbtc = Network::LiquidTestnet.fee_asset().unwrap();
        let paths = [Path::receive(3), Path::receive(0)];
        let outputs = [(usdt(), 1_000_000), (lbtc, 100_000)];
        let mut pset = Pset::from_tx(Transaction {
            version: 2,
            lock_time: LockTime::ZERO,
            input: vec![
                TxIn {
                    previous_output: OutPoint::new(Txid::from_byte_array([9; 32]), 0),
                    ..Default::default()
                },
                TxIn {
                    previous_output: OutPoint::new(Txid::from_byte_array([9; 32]), 1),
                    ..Default::default()
                },
            ],
            output: outputs
                .iter()
                .zip(paths)
                .map(|((asset, value), path)| TxOut {
                    asset: Asset::Explicit(*asset),
                    value: Value::Explicit(*value),
                    nonce: Nonce::Null,
                    script_pubkey: address(&contract, path).unwrap().script_pubkey(),
                    witness: Default::default(),
                })
                .collect(),
        });
        let mut secrets = HashMap::new();
        for (index, (map, (asset, value))) in pset.inputs_mut().iter_mut().zip(outputs).enumerate()
        {
            map.witness_utxo = Some(TxOut {
                asset: Asset::Explicit(asset),
                value: Value::Explicit(value),
                nonce: Nonce::Null,
                script_pubkey: Script::new(),
                witness: Default::default(),
            });
            secrets.insert(
                index,
                TxOutSecrets::new(
                    asset,
                    AssetBlindingFactor::zero(),
                    value,
                    ValueBlindingFactor::zero(),
                ),
            );
        }
        for (map, path) in pset.outputs_mut().iter_mut().zip(paths) {
            let address = address(&contract, path).unwrap();
            map.blinding_key = address
                .blinding_pubkey
                .map(elements::bitcoin::PublicKey::new);
            map.blinder_index = Some(0);
        }
        pset.blind_last(&mut OsRng, &secp256k1_zkp::Secp256k1::new(), &secrets)
            .unwrap();
        let funding = pset.extract_tx().unwrap();
        let coins = paths
            .into_iter()
            .enumerate()
            .map(|(vout, path)| {
                let outpoint = OutPoint::new(funding.txid(), vout as u32);
                Coin::new(&contract, &funding, outpoint, path).unwrap()
            })
            .collect();
        Self {
            contract,
            coins,
            funding,
        }
    }

    /// Someone else's confidential address.
    pub fn payee(byte: u8) -> Address {
        let secp = Secp256k1::new();
        let key = SecretKey::from_slice(&[byte; 32])
            .unwrap()
            .public_key(&secp);
        Address::p2wpkh(
            &elements::bitcoin::PublicKey::new(key),
            Some(key),
            Network::LiquidTestnet.liquid().unwrap(),
        )
    }

    pub fn pset(
        &self,
        coins: &[usize],
        payments: &[(AssetId, u64)],
        sequence: u32,
    ) -> Result<Pset> {
        let coins = coins.iter().map(|index| self.coins[*index].clone());
        let builder = SpendBuilder::new(&self.contract, coins)
            .change(Path::change(4))
            .sequence(sequence);
        payments
            .iter()
            .fold(builder, |builder, (asset, value)| {
                builder.pay(&Self::payee(42), *asset, *value)
            })
            .build()
    }

    /// Spends both coins to any outputs, blinded for any key: what an attacker with the user key
    /// can build. Outputs without a blinding key are explicit.
    pub fn attack(&self, outputs: &[(Script, AssetId, u64, Option<PublicKey>)]) -> Pset {
        let honest = self.pset(&[0, 1], &[], 0xffff_fffd).unwrap();
        let mut transaction = honest.extract_tx().unwrap();
        transaction.output = outputs
            .iter()
            .map(|(script, asset, value, _)| TxOut {
                asset: Asset::Explicit(*asset),
                value: Value::Explicit(*value),
                nonce: Nonce::Null,
                script_pubkey: script.clone(),
                witness: Default::default(),
            })
            .collect();
        let mut pset = Pset::from_tx(transaction);
        for (map, honest) in pset.inputs_mut().iter_mut().zip(honest.inputs()) {
            *map = honest.clone();
        }
        for (map, (.., key)) in pset.outputs_mut().iter_mut().zip(outputs) {
            map.blinding_key = key.map(elements::bitcoin::PublicKey::new);
            map.blinder_index = key.map(|_| 0);
        }
        let secrets = self.coins.iter().map(|coin| coin.secrets).enumerate();
        pset.blind_last(
            &mut OsRng,
            &secp256k1_zkp::Secp256k1::new(),
            &secrets.collect(),
        )
        .unwrap();
        pset
    }

    pub fn spend_coins(
        &self,
        coins: &[usize],
        payments: &[(AssetId, u64)],
        sequence: u32,
    ) -> Result<Spend> {
        Ok(Spend::new(
            &self.contract,
            self.pset(coins, payments, sequence)?,
        )?)
    }

    pub fn spend(&self, payments: &[(AssetId, u64)], sequence: u32) -> Result<Spend> {
        self.spend_coins(&[0, 1], payments, sequence)
    }
}

//! Liquid: addresses, transactions and recovery.

use std::collections::{BTreeMap, HashMap};

#[cfg(feature = "blocking")]
pub use crate::esplora::{Coins, Esplora};
pub use crate::kernel::{
    liquid::{ContractOutput, Leaf, Spend, address, blinding_key, disclose_input, output, unblind},
    simplicity::elements::{
        Address, AssetId, OutPoint, Script, Transaction, TxOut, TxOutSecrets, Txid,
        pset::PartiallySignedTransaction as Pset,
    },
};
use crate::{
    AccountKey, Contract, Error, MAX_INPUTS, Path, Result,
    error::{check_change, invalid},
    kernel::simplicity::{
        bitcoin::{
            bip32::ChildNumber,
            secp256k1::{Message, Secp256k1},
        },
        elements::{
            self, BlockHash, LockTime, SchnorrSighashType, Sequence, TxIn,
            confidential::{Asset, AssetBlindingFactor, Nonce, Value, ValueBlindingFactor},
            secp256k1_zkp::{self, rand::rngs::OsRng},
            sighash::{Prevouts, SighashCache},
            taproot::LeafVersion,
        },
    },
};

const BLINDING_ATTEMPTS: usize = 100;

/// A coin of the contract with its amount.
#[derive(Clone, Debug)]
pub struct Coin {
    /// Where the coin is.
    pub outpoint: OutPoint,
    /// The contract address that holds it.
    pub path: Path,
    /// The output as it is on-chain.
    pub output: TxOut,
    /// Its asset, amount and blinding factors.
    pub secrets: TxOutSecrets,
}

impl Coin {
    /// Reads the output at `outpoint` of `transaction`. Fails if it isn't at `path`, or if its
    /// sender blinded it for someone else.
    pub fn new(
        contract: &Contract,
        transaction: &Transaction,
        outpoint: OutPoint,
        path: Path,
    ) -> Result<Self> {
        if transaction.txid() != outpoint.txid {
            return Err(invalid("the transaction doesn't have the coin's ID"));
        }
        let found = transaction
            .output
            .get(outpoint.vout as usize)
            .ok_or_else(|| invalid(format!("output {outpoint} doesn't exist")))?;
        if found.script_pubkey != output(contract, path)?.script_pubkey {
            return Err(invalid(format!(
                "output {outpoint} isn't at address {path}"
            )));
        }
        Ok(Self {
            outpoint,
            path,
            secrets: unblind(contract, found)?,
            output: found.clone(),
        })
    }
}

#[derive(Clone, Debug)]
enum Rest {
    Contract(Path),
    Address(Address),
}

/// Builds a transaction that spends contract coins of one or more assets.
#[derive(Clone, Debug)]
#[must_use]
pub struct SpendBuilder<'a> {
    contract: &'a Contract,
    coins: Vec<Coin>,
    select: bool,
    /// Whether to prove the inputs' amounts to the service.
    disclose: bool,
    payments: Vec<(Address, AssetId, u64)>,
    rest: Option<Rest>,
    sequence: Sequence,
    /// In satoshis per 1000 virtual bytes.
    fee_rate: u64,
}

impl<'a> SpendBuilder<'a> {
    /// Spends all the given coins. They must include L-BTC for the fee.
    pub fn new(contract: &'a Contract, coins: impl IntoIterator<Item = Coin>) -> Self {
        Self {
            contract,
            coins: coins.into_iter().collect(),
            select: false,
            disclose: true,
            payments: Vec::new(),
            rest: None,
            sequence: Sequence(0xffff_fffd),
            fee_rate: 100,
        }
    }

    /// Spends the largest of the given coins, and only as many as the payments and the fee
    /// need. They must include L-BTC for the fee.
    pub fn select(contract: &'a Contract, coins: impl IntoIterator<Item = Coin>) -> Self {
        let mut builder = Self::new(contract, coins);
        builder.select = true;
        // Someone could send coins whose amounts can't be proven to the service.
        builder.coins.retain(|coin| {
            let (output, secrets) = (&coin.output, &coin.secrets);
            let odd_asset =
                output.asset.is_confidential() && secrets.asset_bf == AssetBlindingFactor::zero();
            let odd_value =
                output.value.is_confidential() && secrets.value_bf == ValueBlindingFactor::zero();
            !odd_asset && !odd_value
        });
        builder
            .coins
            .sort_by_key(|coin| std::cmp::Reverse(coin.secrets.value));
        builder
    }

    /// Adds a payment, in the asset's smallest units.
    pub fn pay(mut self, address: &Address, asset: AssetId, value: u64) -> Self {
        self.payments.push((address.clone(), asset, value));
        self
    }

    /// Returns what is left to the contract: one output per asset, starting at this address.
    pub fn change(mut self, path: Path) -> Self {
        self.rest = Some(Rest::Contract(path));
        self
    }

    /// Sends what is left of every asset to an address outside the contract, for example to
    /// empty it.
    pub fn rest_to(mut self, address: &Address) -> Self {
        self.rest = Some(Rest::Address(address.clone()));
        self
    }

    /// Sets the inputs' sequence. A policy with [`crate::Rules::wait`] needs
    /// `delay.sequence()`.
    pub fn sequence(mut self, sequence: u32) -> Self {
        self.sequence = Sequence(sequence);
        self
    }

    /// In satoshis per 1000 virtual bytes; 100 by default, which is the usual minimum.
    pub fn fee_rate(mut self, rate: u64) -> Self {
        self.fee_rate = rate;
        self
    }

    /// Builds the blinded PSET for co-signing, with the disclosures that the service needs.
    pub fn build(mut self) -> Result<Pset> {
        if !self.select {
            return self.pset(|output| &output.cooperative, 2);
        }
        // Add coins of whatever is missing, until nothing is.
        let mut unused = std::mem::take(&mut self.coins);
        loop {
            let result = self.pset(|output| &output.cooperative, 2);
            let Err(Error::InsufficientFunds { asset, .. }) = &result else {
                return result;
            };
            let next = unused
                .iter()
                .position(|coin| coin.secrets.asset.to_string() == *asset);
            match next {
                Some(index) if self.coins.len() < MAX_INPUTS => {
                    self.coins.push(unused.remove(index));
                }
                _ => return result,
            }
        }
    }

    /// Builds and signs a transaction that spends the coins with the recovery key, without
    /// the service. The network accepts it once every coin is older than the recovery delay.
    ///
    /// Keep to about 10 assets and 200 coins per transaction. With more, blinding can fail,
    /// and nodes may not relay the transaction.
    pub fn recover(mut self, key: &AccountKey) -> Result<Transaction> {
        self.sequence = Sequence(self.contract.recovery_delay().sequence());
        self.disclose = false;
        let genesis_hash = BlockHash::from_byte_array(self.contract.network().genesis_hash());
        let mut tx = self
            .pset(|output| &output.recovery, 1)?
            .extract_tx()
            .map_err(invalid)?;
        let prevouts: Vec<_> = self.coins.iter().map(|coin| coin.output.clone()).collect();
        let secp = Secp256k1::new();
        let mut witnesses = Vec::new();
        let mut cache = SighashCache::new(&tx);
        for (index, coin) in self.coins.iter().enumerate() {
            let output = output(self.contract, coin.path)?;
            let pair = key.keypair(coin.path)?;
            if pair.x_only_public_key().0 != output.keys.recovery {
                return Err(invalid("this isn't the contract's recovery key"));
            }
            let hash = cache
                .taproot_script_spend_signature_hash(
                    index,
                    &Prevouts::All(&prevouts),
                    output.recovery.hash,
                    SchnorrSighashType::Default,
                    genesis_hash,
                )
                .map_err(invalid)?;
            let signature = secp.sign_schnorr(&Message::from_digest(hash.to_byte_array()), &pair);
            witnesses.push(vec![
                signature.as_ref().to_vec(),
                output.recovery.script.to_bytes(),
                output.recovery.control_block.serialize(),
            ]);
        }
        for (input, witness) in tx.input.iter_mut().zip(witnesses) {
            input.witness.script_witness = witness.into();
        }
        Ok(tx)
    }

    fn pset(&self, leaf: fn(&ContractOutput) -> &Leaf, signatures: usize) -> Result<Pset> {
        // Measure the blinded transaction, then build it again with the right fee. The size of
        // the proofs varies by a few bytes, so add one percent.
        let draft = self.assemble(1)?.extract_tx().map_err(invalid)?;
        let witnesses: usize = self
            .coins
            .iter()
            .map(|coin| {
                let output = output(self.contract, coin.path)?;
                let leaf = leaf(&output);
                // Each item has a length of one byte, and the list a count of one byte.
                Ok(1 + signatures * 65
                    + 1
                    + leaf.script.len()
                    + 1
                    + leaf.control_block.serialize().len())
            })
            .sum::<Result<usize>>()?;
        let vsize = (draft.weight() + witnesses).div_ceil(4) as u64;
        let fee = vsize
            .checked_mul(self.fee_rate)
            .and_then(|fee| fee.checked_mul(101))
            .ok_or_else(|| invalid("the fee is too large"))?
            .div_ceil(100_000);
        self.assemble(fee)
    }

    fn assemble(&self, fee: u64) -> Result<Pset> {
        let fee_asset = self
            .contract
            .network()
            .fee_asset()
            .ok_or_else(|| invalid("the contract isn't on Liquid"))?;
        let mut available = BTreeMap::<AssetId, u64>::new();
        for coin in &self.coins {
            let sum = available.entry(coin.secrets.asset).or_default();
            *sum = sum
                .checked_add(coin.secrets.value)
                .ok_or_else(|| invalid("the amounts are too large"))?;
        }
        let mut required = BTreeMap::from([(fee_asset, fee)]);
        for (_, asset, value) in &self.payments {
            let sum = required.entry(*asset).or_default();
            *sum = sum
                .checked_add(*value)
                .ok_or_else(|| invalid("the amounts are too large"))?;
        }
        let mut left = available.clone();
        for (asset, required) in &required {
            let available = available.get(asset).copied().unwrap_or(0);
            let rest = available
                .checked_sub(*required)
                .ok_or(Error::InsufficientFunds {
                    asset: asset.to_string(),
                    available,
                    required: *required,
                })?;
            left.insert(*asset, rest);
        }
        left.retain(|_, value| *value > 0);

        let mut recipients = self.payments.clone();
        let mut paths = vec![None; recipients.len()];
        if !left.is_empty() {
            let rest = self
                .rest
                .as_ref()
                .ok_or_else(|| invalid("something would be left over; set a change address"))?;
            for (offset, (asset, value)) in left.into_iter().enumerate() {
                let (recipient, path) = match rest {
                    Rest::Contract(first) => {
                        let path = Path {
                            index: first.index.saturating_add(offset as u32),
                            ..*first
                        };
                        check_change(path)?;
                        (address(self.contract, path)?, Some(path))
                    }
                    Rest::Address(target) => (target.clone(), None),
                };
                recipients.push((recipient, asset, value));
                paths.push(path);
            }
        }
        let outputs = recipients
            .iter()
            .map(|(address, asset, value)| (address.script_pubkey(), *asset, *value))
            .chain([(Script::new(), fee_asset, fee)])
            .map(|(script_pubkey, asset, value)| TxOut {
                asset: Asset::Explicit(asset),
                value: Value::Explicit(value),
                nonce: Nonce::Null,
                script_pubkey,
                witness: Default::default(),
            })
            .collect();
        let mut pset = Pset::from_tx(Transaction {
            version: 2,
            lock_time: LockTime::ZERO,
            input: self
                .coins
                .iter()
                .map(|coin| TxIn {
                    previous_output: coin.outpoint,
                    sequence: self.sequence,
                    ..Default::default()
                })
                .collect(),
            output: outputs,
        });
        let origin = |output: &ContractOutput| {
            let (fingerprint, account) =
                self.contract.user_key().0.clone().unwrap_or_else(|| {
                    (self.contract.user_key().1.fingerprint(), Default::default())
                });
            let children = [u32::from(output.keys.path.change), output.keys.path.index]
                .map(|index| ChildNumber::Normal { index });
            (
                output.keys.user,
                (
                    vec![output.cooperative.hash],
                    (fingerprint, account.extend(children)),
                ),
            )
        };
        let mut secrets = HashMap::new();
        for (index, (map, coin)) in pset.inputs_mut().iter_mut().zip(&self.coins).enumerate() {
            let output = output(self.contract, coin.path)?;
            map.witness_utxo = Some(coin.output.clone());
            map.tap_internal_key = Some(output.keys.unspendable);
            map.tap_merkle_root = Some(output.merkle_root);
            map.tap_scripts.insert(
                output.cooperative.control_block.clone(),
                (output.cooperative.script.clone(), LeafVersion::default()),
            );
            map.tap_key_origins.extend([origin(&output)]);
            if self.disclose {
                disclose_input(map, coin.secrets)?;
            }
            secrets.insert(index, coin.secrets);
        }
        let mut confidential = false;
        for (map, ((address, ..), path)) in pset
            .outputs_mut()
            .iter_mut()
            .zip(recipients.iter().zip(paths))
        {
            if let Some(key) = address.blinding_pubkey {
                confidential = true;
                map.blinding_key = Some(elements::bitcoin::PublicKey::new(key));
                map.blinder_index = Some(0);
            }
            if let Some(path) = path {
                let output = output(self.contract, path)?;
                map.tap_internal_key = Some(output.keys.unspendable);
                map.tap_key_origins.extend([origin(&output)]);
            }
        }
        if confidential {
            // Surjection proofs pick inputs at random, and can miss the right one if there are
            // many.
            let secp = secp256k1_zkp::Secp256k1::new();
            for attempts_left in (0..BLINDING_ATTEMPTS).rev() {
                let mut blinded = pset.clone();
                match blinded.blind_last(&mut OsRng, &secp, &secrets) {
                    Ok(_) => {
                        pset = blinded;
                        break;
                    }
                    Err(error) if attempts_left == 0 => {
                        return Err(invalid(format!("blinding failed: {error}")));
                    }
                    Err(_) => {}
                }
            }
        } else if self
            .coins
            .iter()
            .any(|coin| coin.output.asset.is_confidential() || coin.output.value.is_confidential())
        {
            return Err(invalid(
                "spending confidential coins needs a confidential payment or change",
            ));
        }
        Ok(pset)
    }
}

//! Bitcoin: addresses, transactions and recovery.
//!
//! A wallet library such as BDK can do all of this with [`Contract::descriptor`]. The builder
//! here is for applications without one.

pub use crate::kernel::{
    bitcoin::{ContractOutput, Leaf, Spend, address, output},
    simplicity::bitcoin::{
        Address, Amount, FeeRate, OutPoint, Psbt, ScriptBuf, Transaction, TxOut, Txid,
    },
};
use crate::{
    AccountKey, Contract, Error, MAX_INPUTS, Path, Result,
    error::{check_change, invalid},
    kernel::simplicity::bitcoin::{
        Sequence, TapSighashType, TxIn, Witness,
        absolute::LockTime,
        hashes::Hash,
        secp256k1::{Message, Secp256k1},
        sighash::{Prevouts, SighashCache},
        taproot::LeafVersion,
        transaction::Version,
    },
};

/// A coin of the contract.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Coin {
    pub outpoint: OutPoint,
    pub path: Path,
    pub value: Amount,
}

#[derive(Clone, Debug)]
enum Rest {
    Contract(Path),
    Script(ScriptBuf),
}

/// Builds a transaction that spends contract coins.
#[derive(Clone, Debug)]
#[must_use]
pub struct SpendBuilder<'a> {
    contract: &'a Contract,
    coins: Vec<Coin>,
    select: bool,
    payments: Vec<TxOut>,
    rest: Option<Rest>,
    sequence: Sequence,
    fee_rate: FeeRate,
}

impl<'a> SpendBuilder<'a> {
    /// Spends all the given coins.
    pub fn new(contract: &'a Contract, coins: impl IntoIterator<Item = Coin>) -> Self {
        Self {
            contract,
            coins: coins.into_iter().collect(),
            select: false,
            payments: Vec::new(),
            rest: None,
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            fee_rate: FeeRate::BROADCAST_MIN,
        }
    }

    /// Spends the largest of the given coins, and only as many as the payments and the fee
    /// need.
    pub fn select(contract: &'a Contract, coins: impl IntoIterator<Item = Coin>) -> Self {
        let mut builder = Self::new(contract, coins);
        builder.select = true;
        builder
            .coins
            .sort_by_key(|coin| std::cmp::Reverse(coin.value));
        builder
    }

    pub fn pay(mut self, address: &Address, value: Amount) -> Self {
        self.payments.push(TxOut {
            value,
            script_pubkey: address.script_pubkey(),
        });
        self
    }

    /// Returns what is left to this address of the contract.
    pub fn change(mut self, path: Path) -> Self {
        self.rest = Some(Rest::Contract(path));
        self
    }

    /// Sends what is left to an address outside the contract, for example to empty it.
    pub fn rest_to(mut self, address: &Address) -> Self {
        self.rest = Some(Rest::Script(address.script_pubkey()));
        self
    }

    /// Sets the inputs' sequence. A policy with [`crate::Rules::wait`] needs
    /// `delay.sequence()`.
    pub fn sequence(mut self, sequence: u32) -> Self {
        self.sequence = Sequence(sequence);
        self
    }

    /// One sat/vB by default.
    pub fn fee_rate(mut self, rate: FeeRate) -> Self {
        self.fee_rate = rate;
        self
    }

    /// Builds the PSBT for co-signing.
    pub fn build(self) -> Result<Psbt> {
        if self.select {
            for count in 1..self.coins.len().min(MAX_INPUTS) {
                let mut attempt = self.clone();
                attempt.coins.truncate(count);
                match attempt.psbt(|output| &output.cooperative, 2) {
                    Err(Error::InsufficientFunds { .. }) => continue,
                    result => return result,
                }
            }
        }
        let mut last = self;
        if last.select {
            last.coins.truncate(MAX_INPUTS);
        }
        last.psbt(|output| &output.cooperative, 2)
    }

    /// Builds and signs a transaction that spends the coins with the recovery key, without
    /// the service. The network accepts it once every coin is older than the recovery delay.
    pub fn recover(mut self, key: &AccountKey) -> Result<Transaction> {
        self.sequence = Sequence(self.contract.recovery_delay().sequence());
        let contract = self.contract;
        let coins = self.coins.clone();
        let psbt = self.psbt(|output| &output.recovery, 1)?;
        let prevouts: Vec<_> = psbt
            .inputs
            .iter()
            .filter_map(|input| input.witness_utxo.clone())
            .collect();
        let mut tx = psbt.unsigned_tx;
        let secp = Secp256k1::new();
        let mut witnesses = Vec::new();
        let mut cache = SighashCache::new(&tx);
        for (index, coin) in coins.iter().enumerate() {
            let output = output(contract, coin.path)?;
            let pair = key.keypair(coin.path)?;
            if pair.x_only_public_key().0 != output.keys.recovery {
                return Err(invalid("this isn't the contract's recovery key"));
            }
            let hash = cache
                .taproot_script_spend_signature_hash(
                    index,
                    &Prevouts::All(&prevouts),
                    output.recovery.hash,
                    TapSighashType::Default,
                )
                .map_err(invalid)?;
            let signature = secp.sign_schnorr(&Message::from_digest(hash.to_byte_array()), &pair);
            witnesses.push(Witness::from_slice(&[
                signature.as_ref().as_slice(),
                output.recovery.script.as_bytes(),
                &output.recovery.control_block.serialize(),
            ]));
        }
        for (input, witness) in tx.input.iter_mut().zip(witnesses) {
            input.witness = witness;
        }
        Ok(tx)
    }

    fn psbt(self, leaf: fn(&ContractOutput) -> &Leaf, signatures: usize) -> Result<Psbt> {
        if self.coins.is_empty() {
            return Err(invalid("select at least one coin"));
        }
        let outputs = self
            .coins
            .iter()
            .map(|coin| output(self.contract, coin.path))
            .collect::<Result<Vec<_>, _>>()?;
        let mut tx = Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: self
                .coins
                .iter()
                .zip(&outputs)
                .map(|(coin, output)| {
                    let leaf = leaf(output);
                    let mut witness = vec![vec![0; 64]; signatures];
                    witness.push(leaf.script.to_bytes());
                    witness.push(leaf.control_block.serialize());
                    TxIn {
                        previous_output: coin.outpoint,
                        sequence: self.sequence,
                        // Placeholder for the exact weight; removed below.
                        witness: Witness::from_slice(&witness),
                        ..Default::default()
                    }
                })
                .collect(),
            output: self.payments,
        };
        if let Some(output) = tx
            .output
            .iter()
            .find(|output| output.value < output.script_pubkey.minimal_non_dust())
        {
            return Err(invalid(format!("the payment of {} is dust", output.value)));
        }
        let available = sum(self.coins.iter().map(|coin| coin.value))?;
        let paid = sum(tx.output.iter().map(|output| output.value))?;
        let fee = |tx: &Transaction| {
            self.fee_rate
                // Nodes round the size up to whole virtual bytes.
                .fee_vb(tx.vsize() as u64)
                .ok_or_else(|| invalid("the fee is too large"))
        };
        let mut change = None;
        let mut has_rest = false;
        if let Some(rest) = self.rest {
            let (script_pubkey, target) = match rest {
                Rest::Contract(path) => {
                    check_change(path)?;
                    let target = output(self.contract, path)?;
                    (target.script_pubkey.clone(), Some(target))
                }
                Rest::Script(script) => (script, None),
            };
            let dust = script_pubkey.minimal_non_dust();
            tx.output.push(TxOut {
                value: Amount::ZERO,
                script_pubkey,
            });
            let value = fee(&tx)?
                .checked_add(paid)
                .and_then(|required| available.checked_sub(required));
            match value.filter(|value| *value >= dust) {
                Some(value) => {
                    tx.output.last_mut().expect("just added").value = value;
                    has_rest = true;
                    change = target;
                }
                // Too little to be worth an output, so it goes to the fee.
                None => drop(tx.output.pop()),
            }
        }
        if tx.output.is_empty() {
            return Err(invalid("add a payment, or coins that cover the fee"));
        }
        let required = fee(&tx)?
            .checked_add(paid)
            .ok_or_else(|| invalid("the amounts are too large"))?;
        if available < required {
            return Err(Error::InsufficientFunds {
                asset: "BTC".into(),
                available: available.to_sat(),
                required: required.to_sat(),
            });
        }
        if !has_rest && available - required > Amount::from_sat(10_000) {
            return Err(invalid(format!(
                "{} would be left over; set a change address",
                available - required
            )));
        }
        for input in &mut tx.input {
            input.witness = Witness::new();
        }
        let mut psbt = Psbt::from_unsigned_tx(tx).map_err(invalid)?;
        let origin = |output: &ContractOutput| {
            let (fingerprint, account) =
                self.contract.user_key().0.clone().unwrap_or_else(|| {
                    (self.contract.user_key().1.fingerprint(), Default::default())
                });
            let children =
                [u32::from(output.keys.path.change), output.keys.path.index].map(|index| {
                    crate::kernel::simplicity::bitcoin::bip32::ChildNumber::Normal { index }
                });
            (
                output.keys.user,
                (
                    vec![output.cooperative.hash],
                    (fingerprint, account.extend(children)),
                ),
            )
        };
        for ((map, output), coin) in psbt.inputs.iter_mut().zip(&outputs).zip(&self.coins) {
            map.witness_utxo = Some(TxOut {
                value: coin.value,
                script_pubkey: output.script_pubkey.clone(),
            });
            map.tap_internal_key = Some(output.keys.unspendable);
            map.tap_merkle_root = Some(output.merkle_root);
            map.tap_scripts.insert(
                output.cooperative.control_block.clone(),
                (output.cooperative.script.clone(), LeafVersion::TapScript),
            );
            map.tap_key_origins.extend([origin(output)]);
        }
        if let (Some(target), Some(map)) = (change, psbt.outputs.last_mut()) {
            map.tap_internal_key = Some(target.keys.unspendable);
            map.tap_key_origins.extend([origin(&target)]);
        }
        Ok(psbt)
    }
}

fn sum(mut values: impl Iterator<Item = Amount>) -> Result<Amount> {
    values
        .try_fold(Amount::ZERO, Amount::checked_add)
        .ok_or_else(|| invalid("the amounts are too large"))
}

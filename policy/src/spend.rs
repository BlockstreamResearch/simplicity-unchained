use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use simplicity::bitcoin::{
    XOnlyPublicKey,
    secp256k1::{Message, schnorr::Signature},
};

use crate::{Contract, Keys, Path, Result, contract::secp, transaction_error};

/// What approvers sign. Both cover the transaction as the policy sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Digest {
    /// `jet::sig_all_hash()`: one input of one transaction, and the contract.
    Input,
    /// `jet::tx_hash()`: the same for every input of one transaction.
    Transaction,
}

/// An input that spends from the contract.
#[derive(Clone, Debug)]
pub struct OwnInput {
    pub index: usize,
    pub keys: Keys,
    /// Hash of the cooperative leaf.
    pub leaf_hash: [u8; 32],
}

/// What a transaction does, as checked locally. Show it to the user before signing.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Summary {
    pub network: String,
    pub txid: String,
    /// In satoshis. On Liquid it's paid in L-BTC.
    pub fee: u64,
    pub inputs: Vec<Input>,
    pub outputs: Vec<Output>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Input {
    pub outpoint: String,
    /// Address path, if the input spends from the contract.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<Path>,
    pub value: u64,
    /// Asset ID on Liquid.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asset: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Output {
    /// Missing for scripts without an address and for the fee output on Liquid. On Liquid it's
    /// the unconfidential address: nobody can check who is able to unblind an output.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    pub script: String,
    /// Address path, if the output pays back to the contract.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<Path>,
    pub value: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub asset: Option<String>,
}

/// A transaction that passed the profile's checks for one contract.
pub trait CheckedSpend: Sized {
    /// Checks a serialized PSBT or PSET.
    fn from_bytes(contract: &Contract, transaction: &[u8]) -> Result<Self>;

    /// Serializes the PSBT or PSET with the signatures added so far.
    fn to_bytes(&self) -> Vec<u8>;

    /// The same without signatures of the contract's inputs. Send this to the service and to
    /// approvers: with the user's signature, the service could finalize a transaction whose
    /// request it seemed to refuse.
    fn to_unsigned_bytes(&self) -> Vec<u8>;

    /// The inputs that spend from the contract; at least one.
    fn own_inputs(&self) -> &[OwnInput];

    /// Runs the policy for one of the contract's inputs and returns its cost in
    /// milliweight. See the crate documentation before calling this with untrusted programs.
    fn evaluate(&self, input: usize, witness: &[u8]) -> Result<u32>;

    fn digest(&self, input: usize, digest: Digest) -> Result<[u8; 32]>;

    /// The message that the service's and the user's transaction signatures sign.
    fn sighash(&self, input: usize) -> Result<[u8; 32]>;

    fn summary(&self) -> &Summary;

    /// Adds a checked signature. Use [`CheckedSpend::add_signature`].
    #[doc(hidden)]
    fn insert_signature(&mut self, input: usize, key: XOnlyPublicKey, signature: Signature);

    /// The signature present for `key`, if any. It isn't checked.
    #[doc(hidden)]
    fn signature(&self, input: usize, key: XOnlyPublicKey) -> Option<Signature>;

    /// Checks every signature and returns the serialized transaction.
    fn finalize(&self) -> Result<Vec<u8>>;

    /// The contract's input at `index`.
    fn own_input(&self, index: usize) -> Result<&OwnInput> {
        self.own_inputs()
            .iter()
            .find(|input| input.index == index)
            .ok_or_else(|| transaction_error(format!("input {index} isn't the contract's")))
    }

    /// Runs the policy for every contract input. Inputs without an entry in `witnesses` get
    /// an empty witness. Returns the costs by input index.
    fn evaluate_all(&self, witnesses: &BTreeMap<usize, Vec<u8>>) -> Result<BTreeMap<usize, u32>> {
        if let Some(index) = witnesses.keys().find(|i| self.own_input(**i).is_err()) {
            return Err(transaction_error(format!(
                "a witness is given for input {index}, which isn't the contract's"
            )));
        }
        self.own_inputs()
            .iter()
            .map(|OwnInput { index, .. }| {
                let witness = witnesses.get(index).map_or(&[][..], Vec::as_slice);
                Ok((*index, self.evaluate(*index, witness)?))
            })
            .collect()
    }

    /// Adds the service's or the user's signature after checking it.
    fn add_signature(
        &mut self,
        input: usize,
        key: XOnlyPublicKey,
        signature: Signature,
    ) -> Result<()> {
        let keys = &self.own_input(input)?.keys;
        if key != keys.service && key != keys.user {
            return Err(transaction_error(format!(
                "input {input}: {key} isn't a key of the cooperative script"
            )));
        }
        self.verify(input, key, &signature)?;
        self.insert_signature(input, key, signature);
        Ok(())
    }

    #[doc(hidden)]
    fn verify(&self, input: usize, key: XOnlyPublicKey, signature: &Signature) -> Result<()> {
        let message = Message::from_digest(self.sighash(input)?);
        secp()
            .verify_schnorr(signature, &message, &key)
            .map_err(|_| transaction_error(format!("input {input}: invalid signature by {key}")))
    }

    /// The service's and the user's signatures of one input, both checked.
    #[doc(hidden)]
    fn signatures(&self, input: &OwnInput) -> Result<[Signature; 2]> {
        let check = |key, name| {
            let signature = self.signature(input.index, key).ok_or_else(|| {
                transaction_error(format!(
                    "input {}: the {name}'s signature is missing",
                    input.index
                ))
            })?;
            self.verify(input.index, key, &signature)?;
            Ok(signature)
        };
        Ok([
            check(input.keys.service, "service")?,
            check(input.keys.user, "user")?,
        ])
    }
}

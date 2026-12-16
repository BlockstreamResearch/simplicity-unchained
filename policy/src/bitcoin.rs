//! `bitcoin-native`: checks of PSBTs and evaluation with the standard Bitcoin jets.

use std::{collections::HashSet, sync::Arc};

use simplicity::{
    bitcoin::{
        Address, Amount, Psbt, ScriptBuf, TapLeafHash, TapNodeHash, TapSighashType, Transaction,
        TxOut, Witness, XOnlyPublicKey,
        consensus::serialize,
        hashes::Hash,
        psbt,
        secp256k1::{Message, schnorr},
        sighash::{Prevouts, SighashCache},
        taproot::{ControlBlock, LeafVersion, Signature, TaprootBuilder, TaprootSpendInfo},
        transaction::Version,
    },
    jet::{self, bitcoin::BitcoinEnv},
};

use crate::{
    Contract, Digest, Input, Keys, MAX_INPUTS, MAX_OUTPUT_INDEX, MAX_OUTPUTS,
    MAX_TRANSACTION_BYTES, Output, OwnInput, Path, Result, Summary, contract::secp, contract_error,
    engine, require, transaction_error,
};

/// Leaf version of Simplicity programs.
const SIMPLICITY_LEAF: u8 = 0xbe;

/// What the standard jets read.
pub(crate) type Env = BitcoinEnv<Arc<Transaction>>;

/// An address of a contract with its spending data.
#[derive(Clone, Debug)]
pub struct ContractOutput {
    pub keys: Keys,
    pub script_pubkey: ScriptBuf,
    pub cooperative: Leaf,
    pub recovery: Leaf,
    pub merkle_root: TapNodeHash,
}

#[derive(Clone, Debug)]
pub struct Leaf {
    pub script: ScriptBuf,
    pub hash: TapLeafHash,
    pub control_block: ControlBlock,
}

/// Derives one address of a Bitcoin contract.
pub fn output(contract: &Contract, path: Path) -> Result<ContractOutput> {
    network(contract)?;
    let keys = contract.keys(path)?;
    let scripts = [&keys.cooperative_script, &keys.recovery_script]
        .map(|script| ScriptBuf::from_bytes(script.clone()));
    let info = tree(
        keys.unspendable,
        TaprootBuilder::new()
            .add_leaf(1, scripts[0].clone())
            .and_then(|tree| tree.add_leaf(1, scripts[1].clone())),
    );
    let [cooperative, recovery] = scripts.map(|script| Leaf {
        hash: TapLeafHash::from_script(&script, LeafVersion::TapScript),
        control_block: info
            .control_block(&(script.clone(), LeafVersion::TapScript))
            .expect("the tree contains both scripts"),
        script,
    });
    Ok(ContractOutput {
        script_pubkey: ScriptBuf::new_p2tr_tweaked(info.output_key()),
        merkle_root: info.merkle_root().expect("the tree isn't empty"),
        cooperative,
        recovery,
        keys,
    })
}

/// The address at `path`.
pub fn address(contract: &Contract, path: Path) -> Result<Address> {
    Address::from_script(&output(contract, path)?.script_pubkey, network(contract)?)
        .map_err(contract_error)
}

fn network(contract: &Contract) -> Result<simplicity::bitcoin::Network> {
    contract
        .network()
        .bitcoin()
        .ok_or_else(|| contract_error("the contract isn't on Bitcoin"))
}

fn tree(
    internal_key: XOnlyPublicKey,
    tree: Result<TaprootBuilder, simplicity::bitcoin::taproot::TaprootBuilderError>,
) -> TaprootSpendInfo {
    tree.expect("two leaves at depth one form a tree")
        .finalize(secp(), internal_key)
        .expect("two leaves at depth one form a tree")
}

/// A checked PSBT.
pub struct Spend {
    contract: Contract,
    psbt: Psbt,
    prevouts: Vec<TxOut>,
    own: Vec<OwnInput>,
    outputs: Vec<ContractOutput>,
    /// The transaction as the policy sees it.
    shown: Arc<Transaction>,
    shown_prevouts: Vec<TxOut>,
    /// Places the program beside the contract's scripts in the policy's Taproot data.
    virtual_leaf: ControlBlock,
    summary: Summary,
}

impl Spend {
    /// Checks a PSBT against the contract.
    ///
    /// Amounts and scripts come from the PSBT. False data can't be abused: the signatures
    /// commit to the amount and script of every input, so they would be invalid on-chain.
    pub fn new(contract: &Contract, psbt: Psbt) -> Result<Self> {
        let network = network(contract)?;
        let tx = &psbt.unsigned_tx;
        require!(tx.version == Version::TWO, "the version must be 2");
        require!(
            (1..=MAX_INPUTS).contains(&tx.input.len())
                && (1..=MAX_OUTPUTS).contains(&tx.output.len()),
            "it must have 1 to {MAX_INPUTS} inputs and 1 to {MAX_OUTPUTS} outputs"
        );
        require!(
            psbt.inputs.len() == tx.input.len() && psbt.outputs.len() == tx.output.len(),
            "the PSBT has the wrong number of input or output maps"
        );
        let mut seen = HashSet::new();
        for (index, input) in tx.input.iter().enumerate() {
            require!(
                seen.insert(input.previous_output),
                "input {index} is a duplicate"
            );
            require!(
                input.script_sig.is_empty() && input.witness.is_empty(),
                "input {index} of the unsigned transaction has a signature"
            );
        }
        let prevouts = psbt
            .inputs
            .iter()
            .zip(&tx.input)
            .enumerate()
            .map(|(index, (map, input))| prevout(index, map, input.previous_output))
            .collect::<Result<Vec<_>>>()?;
        let total = |outputs: &[TxOut], name| {
            outputs
                .iter()
                .try_fold(Amount::ZERO, |sum, output| sum.checked_add(output.value))
                .filter(|sum| *sum <= Amount::MAX_MONEY)
                .ok_or_else(|| transaction_error(format!("the {name} exceed 21 million bitcoin")))
        };
        let fee = total(&prevouts, "inputs")?
            .checked_sub(total(&tx.output, "outputs")?)
            .ok_or_else(|| transaction_error("the outputs exceed the inputs"))?;

        // Find the contract's own inputs and outputs. The PSBT only hints at their paths.
        let canonical = output(contract, Path::default())?;
        let find =
            |script: &ScriptBuf, origins: &TapKeyOrigins| -> Result<Option<ContractOutput>> {
                if !script.is_p2tr() {
                    return Ok(None);
                }
                for path in Contract::hinted_paths(origins.values().map(|(_, source)| source)) {
                    let candidate = output(contract, path)?;
                    if candidate.script_pubkey == *script {
                        return Ok(Some(candidate));
                    }
                }
                Ok(None)
            };
        let mut own = Vec::new();
        let mut outputs = Vec::new();
        let mut inputs = Vec::new();
        for (index, (map, prevout)) in psbt.inputs.iter().zip(&prevouts).enumerate() {
            let found = find(&prevout.script_pubkey, &map.tap_key_origins)?;
            inputs.push(Input {
                outpoint: tx.input[index].previous_output.to_string(),
                path: found.as_ref().map(|output| output.keys.path),
                value: prevout.value.to_sat(),
                asset: None,
            });
            let Some(output) = found else {
                check_outside_input(tx, index, map, &prevouts)?;
                continue;
            };
            require!(
                map.final_script_witness.is_none() && map.final_script_sig.is_none(),
                "input {index} is already finalized"
            );
            require!(
                map.sighash_type
                    .is_none_or(|ty| ty.taproot_hash_ty() == Ok(TapSighashType::Default)),
                "input {index} must use SIGHASH_DEFAULT"
            );
            own.push(OwnInput {
                index,
                keys: output.keys.clone(),
                leaf_hash: output.cooperative.hash.to_byte_array(),
            });
            outputs.push(output);
        }
        require!(!own.is_empty(), "no input spends from the contract");

        // Show every address of the contract to the policy as its first one.
        let mut shown = tx.clone();
        let mut shown_prevouts = prevouts.clone();
        for input in &own {
            shown_prevouts[input.index].script_pubkey = canonical.script_pubkey.clone();
        }
        let mut summary_outputs = Vec::new();
        for (shown, map) in shown.output.iter_mut().zip(&psbt.outputs) {
            let found = find(&shown.script_pubkey, &map.tap_key_origins)?
                .filter(|output| output.keys.path.index < MAX_OUTPUT_INDEX);
            summary_outputs.push(Output {
                address: Address::from_script(&shown.script_pubkey, network)
                    .ok()
                    .map(|address| address.to_string()),
                script: hex::encode(shown.script_pubkey.as_bytes()),
                path: found.as_ref().map(|output| output.keys.path),
                value: shown.value.to_sat(),
                asset: None,
            });
            if found.is_some() {
                shown.script_pubkey = canonical.script_pubkey.clone();
            }
        }
        let summary = Summary {
            network: contract.network().to_string(),
            txid: tx.compute_txid().to_string(),
            fee: fee.to_sat(),
            inputs,
            outputs: summary_outputs,
        };
        let leaf = ScriptBuf::from_bytes(contract.cmr().to_byte_array().to_vec());
        let version = LeafVersion::from_consensus(SIMPLICITY_LEAF).expect("constant leaf version");
        let virtual_leaf = tree(
            canonical.keys.unspendable,
            TaprootBuilder::new()
                .add_leaf_with_ver(1, leaf.clone(), version)
                .and_then(|tree| tree.add_hidden_node(1, canonical.merkle_root)),
        )
        .control_block(&(leaf, version))
        .expect("the tree contains the program");
        Ok(Self {
            contract: contract.clone(),
            prevouts,
            own,
            outputs,
            shown: Arc::new(shown),
            shown_prevouts,
            virtual_leaf,
            summary,
            psbt,
        })
    }

    pub fn psbt(&self) -> &Psbt {
        &self.psbt
    }

    /// Takes the user's signatures from a PSBT that a wallet or device signed.
    pub fn merge(&mut self, signed: &Psbt) -> Result<()> {
        require!(
            signed.unsigned_tx == self.psbt.unsigned_tx
                && signed.inputs.len() == self.psbt.inputs.len(),
            "the signer changed the transaction"
        );
        let found: Vec<_> = self
            .own
            .iter()
            .flat_map(|own| {
                [own.keys.service, own.keys.user].map(|key| {
                    (
                        own.index,
                        key,
                        signature(&signed.inputs[own.index], key, own),
                    )
                })
            })
            .collect();
        for (index, key, signature) in found {
            if let Some(signature) = signature {
                crate::CheckedSpend::add_signature(self, index, key, signature)?;
            }
        }
        Ok(())
    }

    /// Builds the finalized transaction.
    pub fn transaction(&self) -> Result<Transaction> {
        let mut tx = self.psbt.unsigned_tx.clone();
        for (index, (input, map)) in tx.input.iter_mut().zip(&self.psbt.inputs).enumerate() {
            if let Some(position) = self.own.iter().position(|own| own.index == index) {
                let [service, user] = crate::CheckedSpend::signatures(self, &self.own[position])?;
                let leaf = &self.outputs[position].cooperative;
                input.witness = Witness::from_slice(&[
                    user.as_ref().as_slice(),
                    service.as_ref(),
                    leaf.script.as_bytes(),
                    &leaf.control_block.serialize(),
                ]);
            } else if let Some(signature) = &map.tap_key_sig {
                input.witness = Witness::p2tr_key_spend(signature);
            } else if map.final_script_witness.is_some() || map.final_script_sig.is_some() {
                input.witness = map.final_script_witness.clone().unwrap_or_default();
                input.script_sig = map.final_script_sig.clone().unwrap_or_default();
            } else {
                return Err(transaction_error(format!(
                    "input {index} isn't the contract's and isn't finalized"
                )));
            }
        }
        Ok(tx)
    }

    fn env(&self, input: usize) -> Env {
        BitcoinEnv::new(
            Arc::clone(&self.shown),
            &self.shown_prevouts,
            input as u32,
            self.contract.cmr(),
            self.virtual_leaf.clone(),
        )
    }
}

type TapKeyOrigins = std::collections::BTreeMap<
    XOnlyPublicKey,
    (Vec<TapLeafHash>, simplicity::bitcoin::bip32::KeySource),
>;

fn prevout(
    index: usize,
    map: &psbt::Input,
    outpoint: simplicity::bitcoin::OutPoint,
) -> Result<TxOut> {
    let parent = match &map.non_witness_utxo {
        Some(parent) => {
            require!(
                parent.compute_txid() == outpoint.txid,
                "input {index}: non_witness_utxo is another transaction"
            );
            let output = parent.output.get(outpoint.vout as usize);
            Some(output.cloned().ok_or_else(|| {
                transaction_error(format!("input {index}: the spent output doesn't exist"))
            })?)
        }
        None => None,
    };
    match (&map.witness_utxo, parent) {
        (Some(output), Some(parent)) if *output != parent => Err(transaction_error(format!(
            "input {index}: witness_utxo and non_witness_utxo differ"
        ))),
        (Some(output), _) => Ok(output.clone()),
        (None, Some(parent)) => Ok(parent),
        (None, None) => Err(transaction_error(format!(
            "input {index}: witness_utxo is missing"
        ))),
    }
}

/// Checks that an input can't be a contract coin in disguise.
///
/// The policy doesn't count outside inputs. Without this check, two requests could each
/// present one contract coin and hide the other, and evade a limit on their sum. A contract
/// coin can't be spent by its key path, so a key path signature proves that a Taproot coin
/// is someone else's. Contracts don't use other output types.
fn check_outside_input(
    tx: &Transaction,
    index: usize,
    map: &psbt::Input,
    prevouts: &[TxOut],
) -> Result<()> {
    let script = &prevouts[index].script_pubkey;
    if !script.is_p2tr() {
        return Ok(());
    }
    let signature = map.tap_key_sig.or_else(|| {
        let witness = map.final_script_witness.as_ref()?;
        (witness.len() == 1).then(|| Signature::from_slice(&witness[0]).ok())?
    });
    let verified = signature.is_some_and(|signature| {
        let Ok(key) = XOnlyPublicKey::from_slice(&script.as_bytes()[2..]) else {
            return false;
        };
        matches!(
            signature.sighash_type,
            TapSighashType::Default | TapSighashType::All
        ) && SighashCache::new(tx)
            .taproot_key_spend_signature_hash(
                index,
                &Prevouts::All(prevouts),
                signature.sighash_type,
            )
            .is_ok_and(|hash| {
                let message = Message::from_digest(hash.to_byte_array());
                secp()
                    .verify_schnorr(&signature.signature, &message, &key)
                    .is_ok()
            })
    });
    require!(
        verified,
        "input {index} spends a Taproot output that isn't recognized. If it's the contract's, \
         add the user key's tap_key_origins. If it isn't, its owner must sign it first, by key \
         path"
    );
    Ok(())
}

fn signature(map: &psbt::Input, key: XOnlyPublicKey, own: &OwnInput) -> Option<schnorr::Signature> {
    map.tap_script_sigs
        .get(&(key, TapLeafHash::from_byte_array(own.leaf_hash)))
        .filter(|signature| signature.sighash_type == TapSighashType::Default)
        .map(|signature| signature.signature)
}

impl crate::CheckedSpend for Spend {
    fn from_bytes(contract: &Contract, transaction: &[u8]) -> Result<Self> {
        require!(
            transaction.len() <= MAX_TRANSACTION_BYTES,
            "the PSBT exceeds {MAX_TRANSACTION_BYTES} bytes"
        );
        Self::new(
            contract,
            Psbt::deserialize(transaction).map_err(transaction_error)?,
        )
    }

    fn to_bytes(&self) -> Vec<u8> {
        self.psbt.serialize()
    }

    fn to_unsigned_bytes(&self) -> Vec<u8> {
        let mut psbt = self.psbt.clone();
        for own in &self.own {
            psbt.inputs[own.index].tap_script_sigs.clear();
        }
        psbt.serialize()
    }

    fn own_inputs(&self) -> &[OwnInput] {
        &self.own
    }

    fn evaluate(&self, input: usize, witness: &[u8]) -> Result<u32> {
        self.own_input(input)?;
        let job = engine::Job {
            input,
            program: self.contract.program(),
            witness,
            cmr: self.contract.cmr(),
        };
        let env = self.env(input);
        #[cfg(feature = "plugins")]
        if crate::plugins::JetPlugin::loaded(crate::Chain::Bitcoin).is_some() {
            let canonical = output(&self.contract, Path::default())?;
            let script = canonical.cooperative.script.to_bytes();
            return crate::plugins::run_bitcoin(job, env, script);
        }
        engine::run(job, &env)
    }

    fn digest(&self, input: usize, digest: Digest) -> Result<[u8; 32]> {
        self.own_input(input)?;
        let jet = match digest {
            Digest::Input => jet::Bitcoin::SigAllHash,
            Digest::Transaction => jet::Bitcoin::TxHash,
        };
        Ok(engine::hash_jet(&jet, &self.env(input)))
    }

    fn sighash(&self, input: usize) -> Result<[u8; 32]> {
        let leaf = TapLeafHash::from_byte_array(self.own_input(input)?.leaf_hash);
        SighashCache::new(&self.psbt.unsigned_tx)
            .taproot_script_spend_signature_hash(
                input,
                &Prevouts::All(&self.prevouts),
                leaf,
                TapSighashType::Default,
            )
            .map(|hash| hash.to_byte_array())
            .map_err(transaction_error)
    }

    fn summary(&self) -> &Summary {
        &self.summary
    }

    fn insert_signature(
        &mut self,
        input: usize,
        key: XOnlyPublicKey,
        signature: schnorr::Signature,
    ) {
        let Some(position) = self.own.iter().position(|own| own.index == input) else {
            return;
        };
        let leaf = &self.outputs[position].cooperative;
        let map = &mut self.psbt.inputs[input];
        map.tap_scripts.insert(
            leaf.control_block.clone(),
            (leaf.script.clone(), LeafVersion::TapScript),
        );
        map.tap_script_sigs.insert(
            (key, leaf.hash),
            Signature {
                signature,
                sighash_type: TapSighashType::Default,
            },
        );
    }

    fn signature(&self, input: usize, key: XOnlyPublicKey) -> Option<schnorr::Signature> {
        let own = self.own.iter().find(|own| own.index == input)?;
        signature(&self.psbt.inputs[input], key, own)
    }

    fn finalize(&self) -> Result<Vec<u8>> {
        Ok(serialize(&self.transaction()?))
    }
}

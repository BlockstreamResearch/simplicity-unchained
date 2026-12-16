//! `liquid-native`: checks of PSETs and evaluation with the standard Elements jets.
//!
//! Every input and output must disclose its asset and amount with the PSET's blind proofs.
//! The policy sees the disclosed values in place of the commitments, so that the standard
//! jets can read them.

use std::{collections::HashSet, sync::Arc};

use simplicity::{
    bitcoin::{
        XOnlyPublicKey,
        hashes::{Hash, HashEngine, Hmac, HmacEngine, sha256},
        secp256k1::{SecretKey, schnorr},
    },
    elements::{
        self, Address, AssetId, BlockHash, RangeProof, SchnorrSig, SchnorrSighashType, Script,
        SurjectionProof, Transaction, TxOut, TxOutSecrets,
        confidential::{Asset, AssetBlindingFactor, Nonce, Value, ValueBlindingFactor},
        encode::{deserialize, serialize},
        pset::{self, PartiallySignedTransaction as Pset},
        secp256k1_zkp::{Generator, Message, rand::rngs::OsRng},
        sighash::{Prevouts, SighashCache},
        taproot::{
            ControlBlock, LeafVersion, TapLeafHash, TapNodeHash, TaprootBuilder, TaprootSpendInfo,
        },
    },
    jet::{
        self,
        elements::{ElementsEnv, ElementsUtxo},
    },
};

use crate::{
    Contract, Digest, Input, Keys, MAX_INPUTS, MAX_OUTPUT_INDEX, MAX_OUTPUTS,
    MAX_TRANSACTION_BYTES, Output, OwnInput, Path, Result, Summary,
    contract::{secp, tagged_hash},
    contract_error, engine, require, transaction_error,
};

/// Leaf version of Simplicity programs.
const SIMPLICITY_LEAF: u8 = 0xbe;

/// What the standard jets read.
pub(crate) type Env = ElementsEnv<Arc<Transaction>>;

/// An address of a contract with its spending data.
#[derive(Clone, Debug)]
pub struct ContractOutput {
    pub keys: Keys,
    pub script_pubkey: Script,
    pub cooperative: Leaf,
    pub recovery: Leaf,
    pub merkle_root: TapNodeHash,
}

#[derive(Clone, Debug)]
pub struct Leaf {
    pub script: Script,
    pub hash: TapLeafHash,
    pub control_block: ControlBlock,
}

/// Derives one address of a Liquid contract.
pub fn output(contract: &Contract, path: Path) -> Result<ContractOutput> {
    params(contract)?;
    let keys = contract.keys(path)?;
    let scripts = [&keys.cooperative_script, &keys.recovery_script]
        .map(|script| Script::from(script.clone()));
    let version = LeafVersion::default();
    let info = tree(
        keys.unspendable,
        TaprootBuilder::new()
            .add_leaf(1, scripts[0].clone())
            .and_then(|tree| tree.add_leaf(1, scripts[1].clone())),
    );
    let [cooperative, recovery] = scripts.map(|script| Leaf {
        hash: TapLeafHash::from_script(&script, version),
        control_block: info
            .control_block(&(script.clone(), version))
            .expect("the tree contains both scripts"),
        script,
    });
    Ok(ContractOutput {
        script_pubkey: Script::new_v1_p2tr_tweaked(info.output_key()),
        merkle_root: info.merkle_root().expect("the tree isn't empty"),
        cooperative,
        recovery,
        keys,
    })
}

/// The confidential address at `path`.
pub fn address(contract: &Contract, path: Path) -> Result<Address> {
    let script = output(contract, path)?.script_pubkey;
    let blinding_key = blinding_key(contract, &script)?.public_key(secp());
    Address::from_script(&script, Some(blinding_key), params(contract)?)
        .ok_or_else(|| contract_error("the contract's script has no address"))
}

/// Commits to a confidential output with its proofs.
fn blinding_hash(output: &TxOut) -> [u8; 32] {
    tagged_hash(
        "SimplicityUnchained/NativeOutput/v1",
        &[&serialize(output), &serialize(&output.witness)],
    )
}

/// The SLIP-77 blinding key of one of the contract's scripts.
pub fn blinding_key(contract: &Contract, script_pubkey: &Script) -> Result<SecretKey> {
    let master = contract
        .blinding_key()
        .ok_or_else(|| contract_error("the contract isn't on Liquid"))?;
    let mut engine = HmacEngine::<sha256::Hash>::new(&master);
    engine.input(script_pubkey.as_bytes());
    SecretKey::from_slice(&Hmac::<sha256::Hash>::from_engine(engine).to_byte_array())
        .map_err(contract_error)
}

/// Reads the asset and amount of an output that pays the contract. Fails if the output is
/// blinded for someone else.
pub fn unblind(contract: &Contract, output: &TxOut) -> Result<TxOutSecrets> {
    if let (Asset::Explicit(asset), Value::Explicit(value)) = (output.asset, output.value) {
        return Ok(TxOutSecrets::new(
            asset,
            AssetBlindingFactor::zero(),
            value,
            ValueBlindingFactor::zero(),
        ));
    }
    let secrets = output
        .unblind(secp(), blinding_key(contract, &output.script_pubkey)?)
        .map_err(|error| transaction_error(format!("can't unblind the output: {error}")))?;
    // The sender chooses what unblinding returns. With wrong blinding factors, the coin
    // couldn't be spent.
    let asset = Asset::new_confidential(secp(), secrets.asset, secrets.asset_bf);
    let value = Value::new_confidential_from_assetid(
        secp(),
        secrets.value,
        secrets.asset,
        secrets.value_bf,
        secrets.asset_bf,
    );
    require!(
        output.asset == asset && output.value == value,
        "the output's blinding factors are wrong"
    );
    Ok(secrets)
}

fn params(contract: &Contract) -> Result<&'static elements::AddressParams> {
    contract
        .network()
        .liquid()
        .ok_or_else(|| contract_error("the contract isn't on Liquid"))
}

fn tree(
    internal_key: XOnlyPublicKey,
    tree: Result<TaprootBuilder, elements::taproot::TaprootBuilderError>,
) -> TaprootSpendInfo {
    tree.expect("two leaves at depth one form a tree")
        .finalize(secp(), internal_key)
        .expect("two leaves at depth one form a tree")
}

/// Adds an input's asset and amount to a PSET, with proofs that reveal no blinding factors.
/// `secrets` come from unblinding the spent output and stay local.
pub fn disclose_input(map: &mut pset::Input, secrets: TxOutSecrets) -> Result<()> {
    let output = map
        .witness_utxo
        .as_ref()
        .ok_or_else(|| transaction_error("witness_utxo is missing"))?;
    map.asset = Some(secrets.asset);
    map.amount = Some(secrets.value);
    map.blind_asset_proof = match output.asset {
        Asset::Confidential(_) => Some(
            SurjectionProof::blind_asset_proof(&mut OsRng, secp(), secrets.asset, secrets.asset_bf)
                .map_err(transaction_error)?,
        ),
        _ => None,
    };
    map.blind_value_proof = match output.value {
        Value::Confidential(commitment) => Some(
            RangeProof::blind_value_proof(
                &mut OsRng,
                secp(),
                secrets.value,
                commitment,
                asset_generator(output.asset)?,
                secrets.value_bf,
            )
            .map_err(transaction_error)?,
        ),
        _ => None,
    };
    disclosed(
        output,
        map.asset,
        map.amount,
        map.blind_asset_proof.as_ref(),
        map.blind_value_proof.as_ref(),
    )
    .map(drop)
}

fn asset_generator(asset: Asset) -> Result<Generator> {
    asset
        .into_asset_gen(secp())
        .ok_or_else(|| transaction_error("the asset is null"))
}

/// The asset and amount of an output: explicit ones as they are, and confidential ones only
/// if the proofs match the commitments.
fn disclosed(
    output: &TxOut,
    asset: Option<AssetId>,
    amount: Option<u64>,
    asset_proof: Option<&SurjectionProof>,
    value_proof: Option<&RangeProof>,
) -> Result<(AssetId, u64)> {
    let id = match output.asset {
        Asset::Explicit(id) => {
            require!(
                asset.is_none_or(|asset| asset == id),
                "the disclosed asset differs"
            );
            id
        }
        Asset::Confidential(generator) => asset
            .filter(|id| {
                asset_proof
                    .is_some_and(|proof| proof.blind_asset_proof_verify(secp(), *id, generator))
            })
            .ok_or_else(|| transaction_error("the asset isn't disclosed with a valid proof"))?,
        Asset::Null => return Err(transaction_error("the asset is null")),
    };
    let value = match output.value {
        Value::Explicit(value) => {
            require!(
                amount.is_none_or(|amount| amount == value),
                "the disclosed amount differs"
            );
            value
        }
        Value::Confidential(commitment) => {
            let generator = asset_generator(output.asset)?;
            amount
                .filter(|value| {
                    // The library can't check a proof of the maximum value.
                    *value != u64::MAX
                        && value_proof.is_some_and(|proof| {
                            proof.blind_value_proof_verify(secp(), *value, generator, commitment)
                        })
                })
                .ok_or_else(|| transaction_error("the amount isn't disclosed with a valid proof"))?
        }
        Value::Null => return Err(transaction_error("the amount is null")),
    };
    Ok((id, value))
}

/// A checked PSET.
pub struct Spend {
    contract: Contract,
    pset: Pset,
    /// The transaction without input signatures.
    tx: Transaction,
    prevouts: Vec<TxOut>,
    own: Vec<OwnInput>,
    outputs: Vec<ContractOutput>,
    /// The transaction as the policy sees it.
    shown: Arc<Transaction>,
    shown_prevouts: Vec<ElementsUtxo>,
    /// Places the program beside the contract's scripts in the policy's Taproot data.
    virtual_leaf: ControlBlock,
    genesis_hash: BlockHash,
    summary: Summary,
}

impl Spend {
    /// Checks a PSET against the contract.
    ///
    /// Commitments and scripts of the spent outputs come from the PSET. False data can't be
    /// abused: the signatures commit to them for every input, so they would be invalid
    /// on-chain.
    pub fn new(contract: &Contract, pset: Pset) -> Result<Self> {
        let params = params(contract)?;
        let fee_asset = contract.network().fee_asset().expect("Liquid has one");
        let genesis_hash = BlockHash::from_byte_array(contract.network().genesis_hash());
        let tx = unsigned(&pset)?;
        require!(tx.version == 2, "the version must be 2");
        require!(
            (1..=MAX_INPUTS).contains(&tx.input.len())
                && (1..=MAX_OUTPUTS).contains(&tx.output.len()),
            "it must have 1 to {MAX_INPUTS} inputs and 1 to {MAX_OUTPUTS} outputs"
        );
        let mut seen = HashSet::new();
        for (index, input) in tx.input.iter().enumerate() {
            require!(
                seen.insert(input.previous_output),
                "input {index} is a duplicate"
            );
            require!(
                !input.is_pegin && !input.has_issuance(),
                "input {index} is a peg-in or issuance, which isn't supported"
            );
        }
        let prevouts = pset
            .inputs()
            .iter()
            .zip(&tx.input)
            .enumerate()
            .map(|(index, (map, input))| prevout(index, map, input.previous_output))
            .collect::<Result<Vec<_>>>()?;
        // Outputs with an empty script that aren't explicit aren't fees. They would burn coins
        // and look like a fee to a policy.
        let fees: Vec<_> = tx
            .output
            .iter()
            .filter(|output| output.script_pubkey.is_empty())
            .collect();
        require!(
            fees.len() == 1
                && fees[0].is_fee()
                && fees[0].asset == Asset::Explicit(fee_asset)
                && fees[0].nonce == Nonce::Null,
            "it must have exactly one fee output, in L-BTC"
        );
        let fee = fees[0].minimum_value();
        tx.verify_tx_amt_proofs(secp(), &prevouts)
            .map_err(|error| transaction_error(format!("invalid amounts or proofs: {error}")))?;

        // Find the contract's own inputs and outputs. The PSET only hints at their paths.
        let canonical = output(contract, Path::default())?;
        let find = |script: &Script, origins: &TapKeyOrigins| -> Result<Option<ContractOutput>> {
            if !script.is_v1_p2tr() {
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
        let mut shown_prevouts = Vec::new();
        for (index, (map, prevout)) in pset.inputs().iter().zip(&prevouts).enumerate() {
            let (asset, value) = disclosed(
                prevout,
                map.asset,
                map.amount,
                map.blind_asset_proof.as_ref(),
                map.blind_value_proof.as_ref(),
            )
            .map_err(|error| transaction_error(format!("input {index}: {error}")))?;
            let found = find(&prevout.script_pubkey, &map.tap_key_origins)?;
            inputs.push(Input {
                outpoint: tx.input[index].previous_output.to_string(),
                path: found.as_ref().map(|output| output.keys.path),
                value,
                asset: Some(asset.to_string()),
            });
            let shown_script = match &found {
                Some(_) => &canonical.script_pubkey,
                None => &prevout.script_pubkey,
            };
            shown_prevouts.push(ElementsUtxo {
                script_pubkey: shown_script.clone(),
                asset: Asset::Explicit(asset),
                value: Value::Explicit(value),
            });
            let Some(output) = found else {
                check_outside_input(&tx, index, map, &prevouts, genesis_hash)?;
                continue;
            };
            require!(!finalized(map), "input {index} is already finalized");
            require!(
                map.sighash_type.is_none_or(|ty| ty.to_u32() == 0),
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

        // Show disclosed values instead of commitments, and every address of the contract as
        // its first one.
        let mut shown = tx.clone();
        let mut summary_outputs = Vec::new();
        for (index, (shown, map)) in shown.output.iter_mut().zip(pset.outputs()).enumerate() {
            let (asset, value) = disclosed(
                shown,
                map.asset,
                map.amount,
                map.blind_asset_proof.as_ref(),
                map.blind_value_proof.as_ref(),
            )
            .map_err(|error| transaction_error(format!("output {index}: {error}")))?;
            let found = find(&shown.script_pubkey, &map.tap_key_origins)?
                .filter(|output| output.keys.path.index < MAX_OUTPUT_INDEX);
            if found.is_some() {
                // Change that the contract can't unblind would be lost to its owner.
                let secrets = unblind(contract, shown)
                    .map_err(|error| transaction_error(format!("output {index}: {error}")))?;
                require!(
                    (secrets.asset, secrets.value) == (asset, value),
                    "output {index}: the disclosed amount isn't what the contract unblinds"
                );
            }
            summary_outputs.push(Output {
                address: Address::from_script(&shown.script_pubkey, None, params)
                    .map(|address| address.to_string()),
                script: hex::encode(shown.script_pubkey.as_bytes()),
                path: found.as_ref().map(|output| output.keys.path),
                value,
                asset: Some(asset.to_string()),
            });
            // The jets ignore the proofs of explicit outputs. With this nonce, approvals cover
            // them, and policies can tell which outputs are confidential.
            if shown.asset.is_confidential() || shown.value.is_confidential() {
                shown.nonce = Nonce::Explicit(blinding_hash(shown));
            }
            shown.witness = Default::default();
            shown.asset = Asset::Explicit(asset);
            shown.value = Value::Explicit(value);
            if found.is_some() {
                shown.script_pubkey = canonical.script_pubkey.clone();
            }
        }
        let summary = Summary {
            network: contract.network().to_string(),
            txid: tx.txid().to_string(),
            fee,
            inputs,
            outputs: summary_outputs,
        };
        let leaf = Script::from(contract.cmr().to_byte_array().to_vec());
        let version = LeafVersion::from_u8(SIMPLICITY_LEAF).expect("constant leaf version");
        let virtual_leaf = tree(
            canonical.keys.unspendable,
            TaprootBuilder::new()
                .add_leaf_with_ver(1, leaf.clone(), version)
                .and_then(|tree| tree.add_hidden(1, canonical.merkle_root)),
        )
        .control_block(&(leaf, version))
        .expect("the tree contains the program");
        Ok(Self {
            contract: contract.clone(),
            tx,
            prevouts,
            own,
            outputs,
            shown: Arc::new(shown),
            shown_prevouts,
            virtual_leaf,
            genesis_hash,
            summary,
            pset,
        })
    }

    pub fn pset(&self) -> &Pset {
        &self.pset
    }

    /// Takes the user's signatures from a PSET that a wallet or device signed.
    pub fn merge(&mut self, signed: &Pset) -> Result<()> {
        require!(
            unsigned(signed)? == self.tx,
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
                        signature(&signed.inputs()[own.index], key, own),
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
        let mut tx = self.tx.clone();
        for (index, (input, map)) in tx.input.iter_mut().zip(self.pset.inputs()).enumerate() {
            if let Some(position) = self.own.iter().position(|own| own.index == index) {
                let [service, user] = crate::CheckedSpend::signatures(self, &self.own[position])?;
                let leaf = &self.outputs[position].cooperative;
                input.witness.script_witness = vec![
                    user.as_ref().to_vec(),
                    service.as_ref().to_vec(),
                    leaf.script.to_bytes(),
                    leaf.control_block.serialize(),
                ]
                .into();
            } else if let Some(signature) = &map.tap_key_sig {
                input.witness.script_witness = vec![signature.to_vec()].into();
            } else if finalized(map) {
                input.witness.script_witness = map.final_script_witness.clone().unwrap_or_default();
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
        ElementsEnv::new(
            Arc::clone(&self.shown),
            self.shown_prevouts.clone(),
            input as u32,
            self.contract.cmr(),
            self.virtual_leaf.clone(),
            None,
            self.genesis_hash,
        )
    }
}

type TapKeyOrigins = std::collections::BTreeMap<
    XOnlyPublicKey,
    (Vec<TapLeafHash>, simplicity::bitcoin::bip32::KeySource),
>;

/// PSETs made from a transaction have empty fields instead of none.
fn finalized(map: &pset::Input) -> bool {
    let signed = |script: &Script| !script.is_empty();
    map.final_script_sig.as_ref().is_some_and(signed)
        || map
            .final_script_witness
            .as_ref()
            .is_some_and(|witness| !witness.is_empty())
}

/// The transaction of a PSET without input signatures.
fn unsigned(pset: &Pset) -> Result<Transaction> {
    let mut tx = pset.extract_tx().map_err(transaction_error)?;
    for input in &mut tx.input {
        input.script_sig = Script::new();
        input.witness = Default::default();
    }
    Ok(tx)
}

fn prevout(index: usize, map: &pset::Input, outpoint: elements::OutPoint) -> Result<TxOut> {
    let parent = match &map.non_witness_utxo {
        Some(parent) => {
            require!(
                parent.txid() == outpoint.txid,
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
        // PSETs don't carry the spent output's proofs, so compare without them.
        (Some(output), Some(parent)) if serialize(output) != serialize(&parent) => {
            Err(transaction_error(format!(
                "input {index}: witness_utxo and non_witness_utxo differ"
            )))
        }
        (Some(output), _) => Ok(output.clone()),
        (None, Some(parent)) => Ok(parent),
        (None, None) => Err(transaction_error(format!(
            "input {index}: witness_utxo is missing"
        ))),
    }
}

/// Checks that an input can't be a contract coin in disguise. See the Bitcoin version.
fn check_outside_input(
    tx: &Transaction,
    index: usize,
    map: &pset::Input,
    prevouts: &[TxOut],
    genesis_hash: BlockHash,
) -> Result<()> {
    let script = &prevouts[index].script_pubkey;
    if !script.is_v1_p2tr() {
        return Ok(());
    }
    let signature = map.tap_key_sig.or_else(|| {
        let witness = map.final_script_witness.as_ref()?;
        (witness.len() == 1).then(|| SchnorrSig::from_slice(&witness[0]).ok())?
    });
    let verified = signature.is_some_and(|signature| {
        let Ok(key) = XOnlyPublicKey::from_slice(&script.as_bytes()[2..]) else {
            return false;
        };
        matches!(
            signature.hash_ty,
            SchnorrSighashType::Default | SchnorrSighashType::All
        ) && SighashCache::new(tx)
            .taproot_key_spend_signature_hash(
                index,
                &Prevouts::All(prevouts),
                signature.hash_ty,
                genesis_hash,
            )
            .is_ok_and(|hash| {
                let message = Message::from_digest(hash.to_byte_array());
                secp()
                    .verify_schnorr(&signature.sig, &message, &key)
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

fn signature(map: &pset::Input, key: XOnlyPublicKey, own: &OwnInput) -> Option<schnorr::Signature> {
    map.tap_script_sigs
        .get(&(key, TapLeafHash::from_byte_array(own.leaf_hash)))
        .filter(|signature| signature.hash_ty == SchnorrSighashType::Default)
        .map(|signature| signature.sig)
}

impl crate::CheckedSpend for Spend {
    fn from_bytes(contract: &Contract, transaction: &[u8]) -> Result<Self> {
        require!(
            transaction.len() <= MAX_TRANSACTION_BYTES,
            "the PSET exceeds {MAX_TRANSACTION_BYTES} bytes"
        );
        Self::new(
            contract,
            deserialize(transaction).map_err(transaction_error)?,
        )
    }

    fn to_bytes(&self) -> Vec<u8> {
        serialize(&self.pset)
    }

    fn to_unsigned_bytes(&self) -> Vec<u8> {
        let mut pset = self.pset.clone();
        for own in &self.own {
            pset.inputs_mut()[own.index].tap_script_sigs.clear();
        }
        serialize(&pset)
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
        if crate::plugins::JetPlugin::loaded(crate::Chain::Liquid).is_some() {
            let canonical = output(&self.contract, Path::default())?;
            let script = canonical.cooperative.script.to_bytes();
            return crate::plugins::run_liquid(job, env, script);
        }
        engine::run(job, &env)
    }

    fn digest(&self, input: usize, digest: Digest) -> Result<[u8; 32]> {
        self.own_input(input)?;
        let jet = match digest {
            Digest::Input => jet::Elements::SigAllHash,
            Digest::Transaction => jet::Elements::TxHash,
        };
        Ok(engine::hash_jet(&jet, &self.env(input)))
    }

    fn sighash(&self, input: usize) -> Result<[u8; 32]> {
        let leaf = TapLeafHash::from_byte_array(self.own_input(input)?.leaf_hash);
        SighashCache::new(&self.tx)
            .taproot_script_spend_signature_hash(
                input,
                &Prevouts::All(&self.prevouts),
                leaf,
                SchnorrSighashType::Default,
                self.genesis_hash,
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
        let map = &mut self.pset.inputs_mut()[input];
        map.tap_scripts.insert(
            leaf.control_block.clone(),
            (leaf.script.clone(), LeafVersion::default()),
        );
        map.tap_script_sigs.insert(
            (key, leaf.hash),
            SchnorrSig {
                sig: signature,
                hash_ty: SchnorrSighashType::Default,
            },
        );
    }

    fn signature(&self, input: usize, key: XOnlyPublicKey) -> Option<schnorr::Signature> {
        let own = self.own.iter().find(|own| own.index == input)?;
        signature(&self.pset.inputs()[input], key, own)
    }

    fn finalize(&self) -> Result<Vec<u8>> {
        Ok(serialize(&self.transaction()?))
    }
}

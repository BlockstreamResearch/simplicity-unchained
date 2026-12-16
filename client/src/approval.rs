use serde::{Deserialize, Serialize};

use crate::{
    Chain, CheckedSpend, Contract, Digest, Result, Summary, bitcoin,
    error::invalid,
    kernel::simplicity::{
        base64::{Engine as _, engine::general_purpose::STANDARD},
        bitcoin::{
            XOnlyPublicKey,
            secp256k1::{Keypair, Message, Secp256k1, schnorr::Signature},
        },
    },
    liquid,
};

/// Asks someone to approve a transaction. Send it as JSON. It reveals the transaction, including
/// its amounts on Liquid.
///
/// The approver checks it against their own copy of the contract file, so they don't have to
/// trust whoever sent it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalRequest {
    /// [`Contract::id`] in hex.
    pub contract: String,
    /// The PSBT or PSET in base64.
    pub transaction: String,
    /// One of the contract's inputs.
    pub input: usize,
    /// What the approver signs.
    pub digest: Digest,
}

/// An approver's answer. Give the approvals to [`approvals_witness`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Approval {
    /// The approver's x-only key in hex.
    pub public_key: String,
    /// Schnorr signature in hex.
    pub signature: String,
}

impl ApprovalRequest {
    /// Policies made with [`crate::Rules`] use [`Digest::Transaction`], so one request
    /// covers every input.
    pub fn new(
        contract: &Contract,
        spend: &impl CheckedSpend,
        input: usize,
        digest: Digest,
    ) -> Self {
        Self {
            contract: hex::encode(contract.id()),
            transaction: STANDARD.encode(spend.to_unsigned_bytes()),
            input,
            digest,
        }
    }

    /// Checks the transaction and returns what it does and the message to sign. Show the
    /// summary to the approver.
    pub fn check(&self, contract: &Contract) -> Result<(Summary, [u8; 32])> {
        fn run<S: CheckedSpend>(
            contract: &Contract,
            request: &ApprovalRequest,
        ) -> Result<(Summary, [u8; 32])> {
            let transaction = STANDARD.decode(&request.transaction).map_err(invalid)?;
            let spend = S::from_bytes(contract, &transaction)?;
            let digest = spend.digest(request.input, request.digest)?;
            Ok((spend.summary().clone(), digest))
        }
        if self.contract != hex::encode(contract.id()) {
            return Err(invalid("the request is for another contract"));
        }
        match contract.chain() {
            Chain::Bitcoin => run::<bitcoin::Spend>(contract, self),
            Chain::Liquid => run::<liquid::Spend>(contract, self),
        }
    }

    /// Signs the request. Call it only after the approver has seen [`ApprovalRequest::check`].
    pub fn approve(&self, contract: &Contract, key: &Keypair) -> Result<Approval> {
        let (_, digest) = self.check(contract)?;
        let signature = Secp256k1::new().sign_schnorr(&Message::from_digest(digest), key);
        Ok(Approval {
            public_key: key.x_only_public_key().0.to_string(),
            signature: signature.to_string(),
        })
    }
}

/// Checks approvals and encodes them for a [`crate::Rules`] policy with these approver keys.
/// The result is the argument of [`crate::Policy::witness`].
pub fn approvals_witness(
    keys: &[XOnlyPublicKey],
    digest: [u8; 32],
    approvals: &[Approval],
) -> Result<String> {
    let secp = Secp256k1::verification_only();
    let mut slots = vec!["None".to_owned(); keys.len()];
    for approval in approvals {
        let key: XOnlyPublicKey = approval.public_key.parse().map_err(invalid)?;
        let signature: Signature = approval.signature.parse().map_err(invalid)?;
        let slot = keys
            .iter()
            .position(|known| *known == key)
            .ok_or_else(|| invalid(format!("{key} isn't an approver")))?;
        secp.verify_schnorr(&signature, &Message::from_digest(digest), &key)
            .map_err(|_| invalid(format!("the approval by {key} is for something else")))?;
        slots[slot] = format!("Some(0x{signature})");
    }
    Ok(serde_json::json!({
        "APPROVALS": {
            "value": format!("[{}]", slots.join(", ")),
            "type": format!("[Option<Signature>; {}]", keys.len()),
        }
    })
    .to_string())
}

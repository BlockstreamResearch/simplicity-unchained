//! Strict new Liquid profile endpoints. Never accept local unblinding secrets.
use super::{PublicState, SignerState};
use crate::{
    work::{MAX_BODY_BYTES, WorkAvailable, WorkPermit},
    worker::{self, Authorization, Job, Reply, SignRequest},
};
use axum::{
    Json,
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use simplicity_unchained_policy::liquid::{
    self as policy,
    elements::{
        encode::{deserialize, serialize},
        pset::PartiallySignedTransaction as Pset,
        secp256k1_zkp::{Keypair, PublicKey, XOnlyPublicKey},
        taproot::TapNodeHash,
    },
};
use std::str::FromStr;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TweakRequest {
    pub profile_hash: String,
    pub network: String,
    pub program: String,
    pub redeem_script_hex: String,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TransactionRequest {
    pub profile_hash: String,
    pub network: String,
    pub program: String,
    pub redeem_script_hex: String,
    pub pset_hex: String,
    pub input_index: usize,
    pub user_pubkey: String,
    pub user_leaf_hash_hex: String,
    pub witness: Option<String>,
}
type Result<T> = std::result::Result<T, String>;
fn bounded(value: &str) -> Result<()> {
    if value.len() <= MAX_BODY_BYTES {
        Ok(())
    } else {
        Err("encoded field exceeds request limit".into())
    }
}
fn hex_bytes(value: &str) -> Result<Vec<u8>> {
    bounded(value)?;
    hex::decode(value).map_err(|e| e.to_string())
}
fn base64(value: &str) -> Result<Vec<u8>> {
    bounded(value)?;
    STANDARD.decode(value).map_err(|e| e.to_string())
}
fn key(value: &str) -> Result<XOnlyPublicKey> {
    match value.len() {
        64 => XOnlyPublicKey::from_str(value).map_err(|e| e.to_string()),
        66 => PublicKey::from_str(value)
            .map(|k| k.x_only_public_key().0)
            .map_err(|e| e.to_string()),
        _ => Err("expected compressed/x-only public key".into()),
    }
}
fn binding(
    state: &PublicState,
    fingerprint: &str,
    network: &str,
    program: &str,
    data: &str,
) -> Result<(Vec<u8>, Vec<u8>)> {
    if fingerprint != hex::encode(policy::profile_hash()) {
        return Err("liquid-policy-v1 fingerprint mismatch".into());
    }
    if network != state.liquid_network.name() {
        return Err("configured Liquid network mismatch".into());
    }
    Ok((base64(program)?, hex_bytes(data)?))
}
struct DecodedTransaction {
    program: Vec<u8>,
    data: Vec<u8>,
    pset: Pset,
    user: XOnlyPublicKey,
    recovery: TapNodeHash,
}
/// Decodes everything except the program, which only a worker may decode.
fn decode_transaction(state: &PublicState, r: &TransactionRequest) -> Result<DecodedTransaction> {
    let (program, data) = binding(
        state,
        &r.profile_hash,
        &r.network,
        &r.program,
        &r.redeem_script_hex,
    )?;
    let pset = deserialize(&hex_bytes(&r.pset_hex)?).map_err(|e| e.to_string())?;
    let recovery: [u8; 32] = hex_bytes(&r.user_leaf_hash_hex)?
        .try_into()
        .map_err(|_| "recovery hash must be 32 bytes")?;
    Ok(DecodedTransaction {
        program,
        data,
        pset,
        user: key(&r.user_pubkey)?,
        recovery: TapNodeHash::from_byte_array(recovery),
    })
}
fn prepare_context(state: &PublicState, r: &TransactionRequest) -> Result<policy::PreparedPolicy> {
    let decoded = decode_transaction(state, r)?;
    policy::PreparedPolicy::new(
        &decoded.program,
        &decoded.pset,
        r.input_index,
        &decoded.data,
        state.liquid_network,
        state.base_key,
        decoded.user,
        decoded.recovery,
    )
    .map_err(|e| e.to_string())
}
/// Returns the prepared policy and its execution cost if the policy accepts the request.
fn evaluate_request(
    state: &PublicState,
    r: &TransactionRequest,
) -> Result<(policy::PreparedPolicy, u32)> {
    let prepared = prepare_context(state, r)?;
    let witness = base64(
        r.witness
            .as_ref()
            .ok_or("witness is required; use empty string for unit witness")?,
    )?;
    let cost = prepared
        .evaluate_default(&witness)
        .map_err(|e| e.to_string())?;
    Ok((prepared, cost))
}
/// Signs a transaction whose policy was accepted by a worker. The context, and so the
/// signed digest, is rebuilt here from the request. The program is not decoded again.
fn sign_internal(
    state: &SignerState,
    r: &TransactionRequest,
    authorization: &Authorization,
) -> Result<Value> {
    let DecodedTransaction {
        data,
        mut pset,
        user,
        recovery,
        ..
    } = decode_transaction(&state.public, r)?;
    let public = &state.public;
    let context = policy::Context::new(
        &pset,
        r.input_index,
        authorization.cmr,
        &data,
        public.liquid_network,
        public.base_key,
        user,
        recovery,
    )
    .map_err(|e| e.to_string())?;
    let tweak = policy::service_tweak(
        public.base_key,
        authorization.cmr,
        &data,
        public.liquid_network,
    )
    .map_err(|e| e.to_string())?;
    let pair = Keypair::from_secret_key(&state.secp, &state.secret_key)
        .add_xonly_tweak(&state.secp, &tweak)
        .map_err(|e| e.to_string())?;
    let sig = policy::add_signature(&context, &mut pset, pair.secret_key(), true)
        .map_err(|e| e.to_string())?;
    super::log_signature(
        public.liquid_network.name(),
        context.tx().txid(),
        r.input_index,
        context.cooperative().service_pubkey,
        authorization,
    );
    Ok(
        json!({"pset_hex":hex::encode(serialize(&pset)),"signature_hex":hex::encode(sig.sig.as_ref()),"public_key_hex":context.cooperative().service_pubkey.to_string(),"input_index":r.input_index,"context":context.summary(),"execution_cost_milliweight":authorization.execution_cost_milliweight}),
    )
}
fn to_reply(result: Result<Value>) -> Reply {
    match result {
        Ok(body) => Reply::json(StatusCode::OK, &body),
        Err(error) => {
            // Debug formatting escapes line breaks that a request could contain.
            log::warn!("[422] Liquid policy request rejected: {error:?}");
            Reply::json(
                StatusCode::UNPROCESSABLE_ENTITY,
                &json!({"error":error,"code":"invalid_liquid_policy"}),
            )
        }
    }
}
pub(crate) fn prepare_reply(state: &PublicState, r: &TransactionRequest) -> Reply {
    to_reply(prepare_context(state, r).map(|prepared| json!({"context":prepared.summary()})))
}
pub(crate) fn evaluate_reply(state: &PublicState, r: &TransactionRequest) -> Reply {
    to_reply(evaluate_request(state, r).map(|(prepared, cost)| {
        json!({"accepted":true,"context":prepared.summary(),"execution_cost_milliweight":cost})
    }))
}
pub(crate) fn authorize_reply(state: &PublicState, r: &TransactionRequest) -> Reply {
    to_reply(evaluate_request(state, r).map(|(prepared, cost)| {
        json!(Authorization {
            cmr: prepared.cmr().to_byte_array(),
            execution_cost_milliweight: cost,
        })
    }))
}
pub(crate) fn sign_reply(
    state: &SignerState,
    r: &TransactionRequest,
    authorization: &Authorization,
) -> Reply {
    to_reply(sign_internal(state, r, authorization))
}
pub(crate) fn tweak_reply(state: &PublicState, r: &TweakRequest) -> Reply {
    to_reply(tweak_internal(state, r))
}
fn tweak_internal(state: &PublicState, r: &TweakRequest) -> Result<Value> {
    let (program, data) = binding(
        state,
        &r.profile_hash,
        &r.network,
        &r.program,
        &r.redeem_script_hex,
    )?;
    let cmr = policy::policy_cmr(&program)
        .map_err(|e| e.to_string())?
        .to_byte_array();
    let base = state.base_key;
    Ok(
        json!({"profile":policy::PROFILE_NAME,"profile_hash":hex::encode(policy::profile_hash()),"network":state.liquid_network.name(),"genesis_hash":hex::encode(state.liquid_network.genesis_hash().to_byte_array()),"cmr":hex::encode(cmr),"signing_commitment":hex::encode(policy::signing_commitment(cmr,&data,state.liquid_network).map_err(|e| e.to_string())?),"public_key_hex":policy::tweak_public_key(base,cmr,&data,state.liquid_network).map_err(|e| e.to_string())?.to_string(),"base_public_key_hex":base.to_string()}),
    )
}
pub async fn capabilities(State(state): State<SignerState>, permit: WorkPermit) -> Response {
    match permit.run(move || Reply::json(StatusCode::OK, &json!({"profile":policy::PROFILE_NAME,"profile_hash":hex::encode(policy::profile_hash()),"network":state.public.liquid_network.name(),"genesis_hash":hex::encode(state.public.liquid_network.genesis_hash().to_byte_array()),"base_public_key_hex":state.public.base_key.to_string(),"manifest":policy::manifest(),"limits":{"max_body_bytes":MAX_BODY_BYTES,"max_blocking_jobs":state.work.size()},"provenance":"verified PSET exact asset/value disclosure proofs; parent content, NOT chain state"}))).await {
        Ok(reply) => reply.into_response(),
        Err(error) => error.into_response(),
    }
}
pub async fn tweak(
    State(state): State<SignerState>,
    _: WorkAvailable,
    Json(r): Json<TweakRequest>,
) -> Response {
    worker::dispatch(state, Job::LiquidTweak(r)).await
}
pub async fn prepare(
    State(state): State<SignerState>,
    _: WorkAvailable,
    Json(r): Json<TransactionRequest>,
) -> Response {
    worker::dispatch(state, Job::LiquidPrepare(r)).await
}
pub async fn evaluate(
    State(state): State<SignerState>,
    _: WorkAvailable,
    Json(r): Json<TransactionRequest>,
) -> Response {
    worker::dispatch(state, Job::LiquidEvaluate(r)).await
}
pub async fn sign(
    State(state): State<SignerState>,
    _: WorkAvailable,
    Json(r): Json<TransactionRequest>,
) -> Response {
    worker::dispatch(state, Job::Authorize(SignRequest::Liquid(r))).await
}
#[cfg(test)]
mod tests;

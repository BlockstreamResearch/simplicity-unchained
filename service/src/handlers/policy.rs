use std::str::FromStr;

use axum::{
    Json,
    extract::State,
    http::StatusCode,
    response::{IntoResponse, Response},
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use simplicity::bitcoin::{
    self,
    hashes::Hash,
    key::{TapTweak, UntweakedKeypair},
    psbt::Psbt,
    secp256k1::{Message, XOnlyPublicKey},
    taproot::{LeafVersion, TapNodeHash},
};
use simplicity_unchained_core::policy::{
    EvaluationResult, PolicyError, PreparedPolicy, policy_cmr, prepare_policy,
};
use simplicity_unchained_policy::{
    self as policy, Context, ContextSummary, Limits, Manifest, PROFILE_NAME,
};

use super::{PublicState, SignerState};
use crate::{
    work::{MAX_BODY_BYTES, WorkAvailable, WorkPermit},
    worker::{self, Authorization, Job, Reply, SignRequest},
};

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TweakRequest {
    pub profile_hash: String,
    pub network: String,
    pub program: String,
    pub redeem_script_hex: String,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TransactionRequest {
    pub profile_hash: String,
    pub network: String,
    pub program: String,
    pub redeem_script_hex: String,
    pub psbt_hex: String,
    pub input_index: usize,
    pub user_pubkey: String,
    pub user_leaf_hash_hex: String,
    pub witness: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct TweakResponse {
    pub profile: &'static str,
    pub profile_hash: String,
    pub network: &'static str,
    pub genesis_hash: String,
    pub cmr: String,
    pub signing_commitment: String,
    pub public_key_hex: String,
    pub base_public_key_hex: String,
}

#[derive(Debug, Serialize)]
struct CapabilitiesResponse {
    profile: &'static str,
    profile_hash: String,
    network: &'static str,
    genesis_hash: String,
    base_public_key_hex: String,
    manifest: Manifest,
    limits: ServiceLimits,
    provenance: &'static str,
}

#[derive(Debug, Serialize)]
struct ServiceLimits {
    #[serde(flatten)]
    profile: Limits,
    max_body_bytes: usize,
    max_blocking_jobs: usize,
}

#[derive(Debug, Serialize)]
struct PrepareResponse {
    context: ContextSummary,
}

#[derive(Debug, Serialize)]
struct EvaluateResponse {
    accepted: bool,
    context: ContextSummary,
    execution_cost_milliweight: u32,
}

#[derive(Debug, Serialize)]
struct SignResponse {
    psbt_hex: String,
    signature_hex: String,
    public_key_hex: String,
    input_index: usize,
    context: ContextSummary,
    execution_cost_milliweight: u32,
}

#[derive(Debug)]
struct ApiError {
    status: StatusCode,
    code: &'static str,
    message: String,
}

impl ApiError {
    fn invalid(field: &'static str, error: impl std::fmt::Display) -> Self {
        Self {
            status: StatusCode::BAD_REQUEST,
            code: "invalid_request",
            message: format!("{field}: {error}"),
        }
    }

    fn internal(error: impl std::fmt::Display) -> Self {
        log::error!("Policy operation failed: {error}");
        Self {
            status: StatusCode::INTERNAL_SERVER_ERROR,
            code: "internal_error",
            message: "Policy operation failed".to_owned(),
        }
    }

    fn context(error: policy::Error) -> Self {
        let limited = matches!(
            error,
            policy::Error::EvidenceTooLarge
                | policy::Error::ScriptDataTooLarge
                | policy::Error::OutputScriptTooLarge(_)
        );
        Self {
            status: if limited {
                StatusCode::PAYLOAD_TOO_LARGE
            } else {
                StatusCode::UNPROCESSABLE_ENTITY
            },
            code: if limited {
                "profile_limit"
            } else {
                "invalid_context"
            },
            message: error.to_string(),
        }
    }

    fn execution(error: PolicyError) -> Self {
        let (status, code) = match &error {
            PolicyError::Decode(_) => (StatusCode::BAD_REQUEST, "invalid_program_or_witness"),
            PolicyError::Context(_) => (StatusCode::UNPROCESSABLE_ENTITY, "invalid_context"),
            PolicyError::CommitmentMismatch => (StatusCode::BAD_REQUEST, "commitment_mismatch"),
            PolicyError::PolicyRejected(_) => (StatusCode::UNPROCESSABLE_ENTITY, "policy_rejected"),
            PolicyError::ExecutionCostExceeded { .. } | PolicyError::MemoryLimit(_) => {
                (StatusCode::UNPROCESSABLE_ENTITY, "execution_limit")
            }
            PolicyError::Vm(_) => return Self::internal(error),
        };
        if let PolicyError::Context(error) = error {
            return Self::context(error);
        }
        Self {
            status,
            code,
            message: error.to_string(),
        }
    }
}

impl From<ApiError> for Reply {
    fn from(error: ApiError) -> Self {
        #[derive(Serialize)]
        struct ErrorBody {
            error: String,
            code: &'static str,
        }
        log::warn!(
            "[{}] Policy {}: {}",
            error.status,
            error.code,
            error.message
        );
        Reply::json(
            error.status,
            &ErrorBody {
                error: error.message,
                code: error.code,
            },
        )
    }
}

pub(crate) fn configured_network(state: &PublicState) -> (bitcoin::Network, &'static str) {
    match state.bitcoin_network {
        simplicity_unchained_core::BitcoinNetwork::Mainnet => {
            (bitcoin::Network::Bitcoin, "bitcoin")
        }
        simplicity_unchained_core::BitcoinNetwork::Testnet => {
            (bitcoin::Network::Testnet, "testnet")
        }
        simplicity_unchained_core::BitcoinNetwork::Testnet4 => {
            (bitcoin::Network::Testnet4, "testnet4")
        }
    }
}

fn decode_hex(field: &'static str, value: &str) -> Result<Vec<u8>, ApiError> {
    if value.len() > MAX_BODY_BYTES {
        return Err(ApiError::invalid(
            field,
            "encoded data exceeds request limit",
        ));
    }
    hex::decode(value).map_err(|error| ApiError::invalid(field, error))
}

fn decode_base64(field: &'static str, value: &str) -> Result<Vec<u8>, ApiError> {
    if value.len() > MAX_BODY_BYTES {
        return Err(ApiError::invalid(
            field,
            "encoded data exceeds request limit",
        ));
    }
    STANDARD
        .decode(value)
        .map_err(|error| ApiError::invalid(field, error))
}

fn decode_user_key(value: &str) -> Result<XOnlyPublicKey, ApiError> {
    if value.len() == 64 {
        XOnlyPublicKey::from_str(value).map_err(|error| ApiError::invalid("user_pubkey", error))
    } else {
        bitcoin::secp256k1::PublicKey::from_str(value)
            .map(|key| key.x_only_public_key().0)
            .map_err(|error| ApiError::invalid("user_pubkey", error))
    }
}

fn decode_recovery_hash(value: &str) -> Result<bitcoin::TapNodeHash, ApiError> {
    let bytes = decode_hex("user_leaf_hash_hex", value)?;
    bitcoin::TapNodeHash::from_slice(&bytes)
        .map_err(|error| ApiError::invalid("user_leaf_hash_hex", error))
}

struct Binding {
    program: Vec<u8>,
    script: Vec<u8>,
    network: bitcoin::Network,
}

fn decode_binding(
    state: &PublicState,
    profile_hash: &str,
    network: &str,
    program: &str,
    script: &str,
) -> Result<Binding, ApiError> {
    if decode_hex("profile_hash", profile_hash)? != policy::profile_hash() {
        return Err(ApiError::invalid(
            "profile_hash",
            "unsupported profile fingerprint",
        ));
    }
    let (configured, name) = configured_network(state);
    if network != name {
        return Err(ApiError::invalid(
            "network",
            format!("service is configured for {name}"),
        ));
    }
    let program = decode_base64("program", program)?;
    if program.is_empty() {
        return Err(ApiError::invalid("program", "empty program"));
    }
    let script = decode_hex("redeem_script_hex", script)?;
    if script.len() > policy::MAX_SCRIPT_BYTES {
        return Err(ApiError::context(policy::Error::ScriptDataTooLarge));
    }
    Ok(Binding {
        program,
        script,
        network: configured,
    })
}

struct DecodedTransaction {
    binding: Binding,
    psbt: Psbt,
    user: XOnlyPublicKey,
    recovery: TapNodeHash,
}

/// Decodes everything except the program, which only a worker may decode.
fn decode_transaction(
    state: &PublicState,
    request: &TransactionRequest,
) -> Result<DecodedTransaction, ApiError> {
    let binding = decode_binding(
        state,
        &request.profile_hash,
        &request.network,
        &request.program,
        &request.redeem_script_hex,
    )?;
    let bytes = decode_hex("psbt_hex", &request.psbt_hex)?;
    Ok(DecodedTransaction {
        binding,
        psbt: Psbt::deserialize(&bytes).map_err(|error| ApiError::invalid("psbt_hex", error))?,
        user: decode_user_key(&request.user_pubkey)?,
        recovery: decode_recovery_hash(&request.user_leaf_hash_hex)?,
    })
}

fn prepare_request(
    state: &PublicState,
    request: &TransactionRequest,
) -> Result<PreparedPolicy, ApiError> {
    let decoded = decode_transaction(state, request)?;
    prepare_policy(
        &decoded.binding.program,
        &decoded.psbt,
        request.input_index,
        &decoded.binding.script,
        decoded.binding.network,
        state.base_key,
        decoded.user,
        decoded.recovery,
    )
    .map_err(ApiError::execution)
}

fn witness(request: &TransactionRequest) -> Result<Vec<u8>, ApiError> {
    let value = request.witness.as_deref().ok_or_else(|| {
        ApiError::invalid("witness", "required; use an empty string for zero bits")
    })?;
    decode_base64("witness", value)
}

fn capabilities_internal(state: &SignerState) -> Result<CapabilitiesResponse, ApiError> {
    let (network, name) = configured_network(&state.public);
    let manifest = policy::manifest();
    Ok(CapabilitiesResponse {
        profile: PROFILE_NAME,
        profile_hash: hex::encode(policy::profile_hash()),
        network: name,
        genesis_hash: hex::encode(policy::genesis_hash(network).map_err(ApiError::context)?),
        base_public_key_hex: state.public.base_key.to_string(),
        limits: ServiceLimits {
            profile: manifest.limits.clone(),
            max_body_bytes: MAX_BODY_BYTES,
            max_blocking_jobs: state.work.size(),
        },
        manifest,
        provenance: "parent-txid-verified",
    })
}

fn tweak_internal(state: &PublicState, request: TweakRequest) -> Result<TweakResponse, ApiError> {
    let binding = decode_binding(
        state,
        &request.profile_hash,
        &request.network,
        &request.program,
        &request.redeem_script_hex,
    )?;
    let cmr = policy_cmr(&binding.program).map_err(ApiError::execution)?;
    let key = state.base_key;
    Ok(TweakResponse {
        profile: PROFILE_NAME,
        profile_hash: hex::encode(policy::profile_hash()),
        network: configured_network(state).1,
        genesis_hash: hex::encode(
            policy::genesis_hash(binding.network).map_err(ApiError::context)?,
        ),
        cmr: hex::encode(cmr.to_byte_array()),
        signing_commitment: hex::encode(
            policy::signing_commitment(cmr.to_byte_array(), &binding.script, binding.network)
                .map_err(ApiError::context)?,
        ),
        public_key_hex: policy::tweak_public_key(
            key,
            cmr.to_byte_array(),
            &binding.script,
            binding.network,
        )
        .map_err(ApiError::context)?
        .to_string(),
        base_public_key_hex: key.to_string(),
    })
}

fn prepare_internal(
    state: &PublicState,
    request: TransactionRequest,
) -> Result<PrepareResponse, ApiError> {
    Ok(PrepareResponse {
        context: prepare_request(state, &request)?.summary(),
    })
}

fn evaluate_internal(
    state: &PublicState,
    request: &TransactionRequest,
) -> Result<EvaluationResult, ApiError> {
    prepare_request(state, request)?
        .evaluate_default(&witness(request)?)
        .map_err(ApiError::execution)
}

/// Signs a transaction whose policy was accepted by a worker. The context, and so the
/// signed digest, is rebuilt here from the request. The program is not decoded again.
fn sign_internal(
    state: &SignerState,
    request: &TransactionRequest,
    authorization: &Authorization,
) -> Result<SignResponse, ApiError> {
    let DecodedTransaction {
        binding,
        mut psbt,
        user,
        recovery,
    } = decode_transaction(&state.public, request)?;
    let context = Context::new(
        &psbt,
        request.input_index,
        authorization.cmr,
        &binding.script,
        binding.network,
        state.public.base_key,
        user,
        recovery,
    )
    .map_err(ApiError::context)?;
    let keypair = UntweakedKeypair::from_secret_key(&*state.secp, &state.secret_key).tap_tweak(
        &*state.secp,
        Some(TapNodeHash::from_byte_array(context.signing_commitment())),
    );
    let (public_key, _) = keypair.public_parts();
    let public_key = public_key.to_x_only_public_key();
    if public_key != context.service_pubkey() {
        return Err(ApiError::internal("policy public/private tweak mismatch"));
    }
    let message = Message::from_digest(context.sighash());
    let signature = state.secp.sign_schnorr(&message, &keypair.to_keypair());
    state
        .secp
        .verify_schnorr(&signature, &message, &public_key)
        .map_err(ApiError::internal)?;
    super::log_signature(
        configured_network(&state.public).1,
        context.tx().compute_txid(),
        request.input_index,
        public_key,
        authorization,
    );
    let input = &mut psbt.inputs[request.input_index];
    input.tap_script_sigs.insert(
        (public_key, context.cooperative_leaf_hash()),
        bitcoin::taproot::Signature {
            signature,
            sighash_type: bitcoin::TapSighashType::Default,
        },
    );
    input.tap_scripts.insert(
        context.control_block().clone(),
        (context.cooperative_script().clone(), LeafVersion::TapScript),
    );
    Ok(SignResponse {
        psbt_hex: hex::encode(psbt.serialize()),
        signature_hex: hex::encode(signature.as_ref()),
        public_key_hex: public_key.to_string(),
        input_index: request.input_index,
        context: context.summary(),
        execution_cost_milliweight: authorization.execution_cost_milliweight,
    })
}

fn reply<T: Serialize>(operation: &'static str, result: Result<T, ApiError>) -> Reply {
    match result {
        Ok(response) => {
            log::info!("[200] Policy {operation} successful");
            Reply::json(StatusCode::OK, &response)
        }
        Err(error) => error.into(),
    }
}

pub(crate) fn tweak_reply(state: &PublicState, request: TweakRequest) -> Reply {
    reply("tweak", tweak_internal(state, request))
}

pub(crate) fn prepare_reply(state: &PublicState, request: TransactionRequest) -> Reply {
    reply("prepare", prepare_internal(state, request))
}

pub(crate) fn evaluate_reply(state: &PublicState, request: TransactionRequest) -> Reply {
    let result = evaluate_internal(state, &request).map(|evaluation| EvaluateResponse {
        accepted: true,
        context: evaluation.context,
        execution_cost_milliweight: evaluation.cost_milliweight,
    });
    reply("evaluate", result)
}

pub(crate) fn authorize_reply(state: &PublicState, request: &TransactionRequest) -> Reply {
    let result = evaluate_internal(state, request).map(|evaluation| Authorization {
        cmr: evaluation.cmr.to_byte_array(),
        execution_cost_milliweight: evaluation.cost_milliweight,
    });
    reply("authorize", result)
}

pub(crate) fn sign_reply(
    state: &SignerState,
    request: &TransactionRequest,
    authorization: &Authorization,
) -> Reply {
    reply("sign", sign_internal(state, request, authorization))
}

pub async fn capabilities(State(state): State<SignerState>, permit: WorkPermit) -> Response {
    let job = move || reply("capabilities", capabilities_internal(&state));
    match permit.run(job).await {
        Ok(reply) => reply.into_response(),
        Err(error) => error.into_response(),
    }
}

pub async fn tweak(
    State(state): State<SignerState>,
    _: WorkAvailable,
    Json(request): Json<TweakRequest>,
) -> Response {
    worker::dispatch(state, Job::BitcoinTweak(request)).await
}

pub async fn prepare(
    State(state): State<SignerState>,
    _: WorkAvailable,
    Json(request): Json<TransactionRequest>,
) -> Response {
    worker::dispatch(state, Job::BitcoinPrepare(request)).await
}

pub async fn evaluate(
    State(state): State<SignerState>,
    _: WorkAvailable,
    Json(request): Json<TransactionRequest>,
) -> Response {
    worker::dispatch(state, Job::BitcoinEvaluate(request)).await
}

pub async fn sign(
    State(state): State<SignerState>,
    _: WorkAvailable,
    Json(request): Json<TransactionRequest>,
) -> Response {
    worker::dispatch(state, Job::Authorize(SignRequest::Bitcoin(request))).await
}

#[cfg(test)]
mod tests;

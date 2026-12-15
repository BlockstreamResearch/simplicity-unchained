pub mod liquid_policy;
pub mod policy;

use std::sync::Arc;

use axum::{
    Json, Router,
    extract::DefaultBodyLimit,
    middleware,
    response::IntoResponse,
    routing::{get, post},
};
use serde_json::json;
use simplicity::elements::secp256k1_zkp::{All, Keypair, Secp256k1, SecretKey, XOnlyPublicKey};
use simplicity_unchained_core::BitcoinNetwork;
use simplicity_unchained_policy::liquid;

use crate::{
    work::{MAX_BODY_BYTES, WorkPool},
    worker::Authorization,
};

async fn version() -> impl IntoResponse {
    Json(json!({ "version": env!("CARGO_PKG_VERSION") }))
}

pub fn routes(signer_state: SignerState) -> Router {
    Router::new()
        .route(
            "/simplicity-unchained/policy/liquid/capabilities",
            get(liquid_policy::capabilities),
        )
        .route(
            "/simplicity-unchained/policy/liquid/tweak",
            post(liquid_policy::tweak),
        )
        .route(
            "/simplicity-unchained/policy/liquid/prepare",
            post(liquid_policy::prepare),
        )
        .route(
            "/simplicity-unchained/policy/liquid/evaluate",
            post(liquid_policy::evaluate),
        )
        .route(
            "/simplicity-unchained/policy/liquid/sign",
            post(liquid_policy::sign),
        )
        .route("/simplicity-unchained/version", get(version))
        .route(
            "/simplicity-unchained/policy/bitcoin/capabilities",
            get(policy::capabilities),
        )
        .route(
            "/simplicity-unchained/policy/bitcoin/tweak",
            post(policy::tweak),
        )
        .route(
            "/simplicity-unchained/policy/bitcoin/prepare",
            post(policy::prepare),
        )
        .route(
            "/simplicity-unchained/policy/bitcoin/evaluate",
            post(policy::evaluate),
        )
        .route(
            "/simplicity-unchained/policy/bitcoin/sign",
            post(policy::sign),
        )
        .route_layer(middleware::from_fn_with_state(
            signer_state.work.request_timeout(),
            crate::work::request_deadline,
        ))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .with_state(signer_state)
}

/// Records a signature for auditing. Every value is derived by the service, so a client
/// cannot inject text into the log.
fn log_signature(
    network: &str,
    txid: impl std::fmt::Display,
    input_index: usize,
    public_key: XOnlyPublicKey,
    authorization: &Authorization,
) {
    log::info!(
        "Signed transaction: network={network} txid={txid} input={input_index} cmr={} \
         public_key={public_key} execution_cost_milliweight={}",
        hex::encode(authorization.cmr),
        authorization.execution_cost_milliweight,
    );
}

/// What policy operations need. Contains no secrets, so it can be given to a worker.
#[derive(Clone, Copy, Debug)]
pub struct PublicState {
    pub base_key: XOnlyPublicKey,
    pub bitcoin_network: BitcoinNetwork,
    pub liquid_network: liquid::Network,
}

#[derive(Clone, Debug)]
pub struct SignerState {
    pub public: PublicState,
    pub secret_key: SecretKey,
    pub secp: Arc<Secp256k1<All>>,
    pub(crate) work: WorkPool,
}

impl SignerState {
    pub(crate) fn new(
        secret_key_hex: &str,
        bitcoin_network: BitcoinNetwork,
        liquid_network: liquid::Network,
        work: WorkPool,
    ) -> Result<Self, String> {
        let secret_key_bytes =
            hex::decode(secret_key_hex).map_err(|e| format!("Invalid private key hex: {}", e))?;
        let secret_key = SecretKey::from_slice(&secret_key_bytes)
            .map_err(|e| format!("Invalid private key: {}", e))?;
        let secp = Secp256k1::new();
        Ok(Self {
            public: PublicState {
                base_key: Keypair::from_secret_key(&secp, &secret_key)
                    .x_only_public_key()
                    .0,
                bitcoin_network,
                liquid_network,
            },
            secret_key,
            secp: Arc::new(secp),
            work,
        })
    }
}

#[cfg(test)]
mod tests;

//! The HTTP API. Both chains share every operation; only the transaction format differs.

use std::{collections::BTreeMap, path::PathBuf};

use axum::{
    Json, Router,
    extract::{DefaultBodyLimit, State},
    http::StatusCode,
    middleware,
    response::{IntoResponse, Response},
    routing::{any, get, post},
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use simplicity_unchained_policy::{
    Chain, CheckedSpend, Contract, ContractSpec, Error, Network, Summary,
    api::{
        self, Capabilities, ContractRequest, ContractResponse, ErrorResponse, EvaluateResponse,
        InputSignature, SignResponse, TransactionRequest,
    },
    bitcoin, liquid,
    plugins::JetPlugin,
    simplicity::bitcoin::{
        XOnlyPublicKey,
        bip32::ChildNumber,
        secp256k1::{Keypair, Message, Secp256k1, SecretKey},
    },
};

use crate::{
    work::{MAX_BODY_BYTES, WorkAvailable, WorkPool},
    worker::{self, Authorization, Job, Reply},
};

/// Characters of an error that are logged.
const MAX_LOGGED_ERROR: usize = 300;

/// What checks and evaluation need. Contains no secrets, so it can be given to a worker.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PublicState {
    pub service_key: XOnlyPublicKey,
    pub bitcoin_network: Network,
    pub liquid_network: Network,
    pub jet_plugin: Option<JetPluginFile>,
}

/// The plugin as the service found it when it started.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JetPluginFile {
    pub path: PathBuf,
    /// Workers refuse the file if it changed since the start.
    pub sha256: [u8; 32],
    pub chain: Chain,
    pub jets: Vec<String>,
}

impl PublicState {
    fn network(&self, chain: Chain) -> Network {
        match chain {
            Chain::Bitcoin => self.bitcoin_network,
            Chain::Liquid => self.liquid_network,
        }
    }

    fn jet_plugin(&self, chain: Chain) -> Option<&JetPluginFile> {
        self.jet_plugin
            .as_ref()
            .filter(|plugin| plugin.chain == chain)
    }

    /// [`PublicState::check`], and loads the chain's plugin. Plugins are native code, so only a
    /// worker may call it.
    fn check_and_load(&self, spec: &ContractSpec) -> Result<(), ApiError> {
        self.check(spec)?;
        if let Some(plugin) = self.jet_plugin(spec.network.chain()) {
            JetPlugin::load(&plugin.path, Some(plugin.sha256)).map_err(ApiError::internal)?;
        }
        Ok(())
    }

    /// Checks that the contract belongs to this service before deriving anything from it.
    fn check(&self, spec: &ContractSpec) -> Result<(), ApiError> {
        let configured = self.network(spec.network.chain());
        if spec.network != configured {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "wrong_network",
                format!(
                    "this service signs on {configured}, not on {}",
                    spec.network
                ),
            ));
        }
        if spec.service_key.parse() != Ok(self.service_key) {
            return Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "wrong_service_key",
                format!(
                    "the contract names another service; this one is {}",
                    self.service_key
                ),
            ));
        }
        Ok(())
    }
}

/// Loads the configured plugin when the service starts, to describe it. Only a worker may call
/// it.
pub(crate) fn plugin_reply(path: PathBuf, sha256: [u8; 32]) -> Reply {
    let result = JetPlugin::load(&path, Some(sha256))
        .map(|plugin| JetPluginFile {
            chain: plugin.chain(),
            jets: plugin.jets().into_iter().map(str::to_owned).collect(),
            path,
            sha256,
        })
        .map_err(|error| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "jet_plugin", error));
    reply("load jet plugin", result)
}

#[derive(Clone, Debug)]
pub struct SignerState {
    pub public: PublicState,
    secret_key: SecretKey,
    pub(crate) work: WorkPool,
}

impl SignerState {
    pub(crate) fn new(
        secret_key_hex: &str,
        bitcoin_network: Network,
        liquid_network: Network,
        work: WorkPool,
    ) -> Result<Self, String> {
        let bytes =
            hex::decode(secret_key_hex).map_err(|e| format!("Invalid private key hex: {e}"))?;
        let secret_key =
            SecretKey::from_slice(&bytes).map_err(|e| format!("Invalid private key: {e}"))?;
        if bitcoin_network.chain() != Chain::Bitcoin || liquid_network.chain() != Chain::Liquid {
            return Err("bitcoin_network and liquid_network must be on their own chains".into());
        }
        Ok(Self {
            public: PublicState {
                service_key: secret_key.x_only_public_key(&Secp256k1::new()).0,
                bitcoin_network,
                liquid_network,
                jet_plugin: None,
            },
            secret_key,
            work,
        })
    }
}

#[derive(Debug)]
pub(crate) struct ApiError {
    status: StatusCode,
    body: ErrorResponse,
}

impl ApiError {
    fn new(status: StatusCode, code: &str, error: impl ToString) -> Self {
        Self {
            status,
            body: ErrorResponse {
                error: error.to_string(),
                code: code.into(),
            },
        }
    }

    fn internal(error: impl std::fmt::Display) -> Self {
        log::error!("Signing failed: {error}");
        Self::new(
            StatusCode::INTERNAL_SERVER_ERROR,
            "internal_error",
            "Signing failed",
        )
    }
}

impl From<Error> for ApiError {
    fn from(error: Error) -> Self {
        let (status, code) = match &error {
            Error::Contract(_) => (StatusCode::BAD_REQUEST, "invalid_contract"),
            Error::Program(_) => (StatusCode::BAD_REQUEST, "invalid_program"),
            Error::Transaction(_) => (StatusCode::UNPROCESSABLE_ENTITY, "invalid_transaction"),
            Error::Rejected { .. } => (StatusCode::UNPROCESSABLE_ENTITY, "policy_rejected"),
            Error::Limit(_) => (StatusCode::UNPROCESSABLE_ENTITY, "execution_limit"),
            _ => return Self::internal(error),
        };
        Self::new(status, code, error)
    }
}

fn reply<T: Serialize>(operation: &str, result: Result<T, ApiError>) -> Reply {
    match result {
        Ok(body) => {
            log::info!("[200] {operation} successful");
            Reply::json(StatusCode::OK, &body)
        }
        Err(ApiError { status, body }) => {
            // Parts of the text come from the client. Quoting keeps it on one line.
            let error: String = body.error.chars().take(MAX_LOGGED_ERROR).collect();
            log::warn!("[{status}] {operation} {}: {error:?}", body.code);
            Reply::json(status, &body)
        }
    }
}

/// Derives the contract. Decodes the program, so only a worker may call it.
pub(crate) fn contract_reply(state: &PublicState, request: ContractRequest) -> Reply {
    let derive = || {
        state.check_and_load(&request.contract)?;
        let contract = Contract::from_spec(request.contract)?;
        Ok(ContractResponse {
            cmr: contract.cmr().to_string(),
            descriptor: contract.descriptor(),
        })
    };
    reply("contract", derive())
}

struct Verdict {
    cmr: [u8; 32],
    costs: BTreeMap<usize, u32>,
    summary: Summary,
}

/// Checks the transaction and runs the policy, so only a worker may call it.
fn evaluate(state: &PublicState, request: &TransactionRequest) -> Result<Verdict, ApiError> {
    fn run<S: CheckedSpend>(
        contract: &Contract,
        request: &TransactionRequest,
    ) -> Result<Verdict, ApiError> {
        let spend = S::from_bytes(contract, &request.transaction()?)?;
        Ok(Verdict {
            cmr: contract.cmr().to_byte_array(),
            costs: spend.evaluate_all(&request.witnesses()?)?,
            summary: spend.summary().clone(),
        })
    }
    state.check_and_load(&request.contract)?;
    let contract = Contract::from_spec(request.contract.clone())?;
    match contract.chain() {
        Chain::Bitcoin => run::<bitcoin::Spend>(&contract, request),
        Chain::Liquid => run::<liquid::Spend>(&contract, request),
    }
}

pub(crate) fn evaluate_reply(state: &PublicState, request: &TransactionRequest) -> Reply {
    let result = evaluate(state, request).map(|verdict| EvaluateResponse {
        summary: verdict.summary,
        costs: verdict.costs,
    });
    reply("evaluate", result)
}

pub(crate) fn authorize_reply(state: &PublicState, request: &TransactionRequest) -> Reply {
    let result = evaluate(state, request).map(|verdict| Authorization {
        cmr: verdict.cmr,
        costs: verdict.costs,
    });
    reply("authorize", result)
}

/// Signs a transaction whose policy was accepted by a worker. Everything that is signed is
/// derived here again from the request. The program isn't decoded again.
pub(crate) fn sign_reply(
    state: &SignerState,
    request: &TransactionRequest,
    authorization: Authorization,
) -> Reply {
    fn run<S: CheckedSpend>(
        state: &SignerState,
        contract: &Contract,
        request: &TransactionRequest,
        authorization: Authorization,
    ) -> Result<SignResponse, ApiError> {
        let spend = S::from_bytes(contract, &request.transaction()?)?;
        let own = spend.own_inputs();
        if !own
            .iter()
            .map(|input| &input.index)
            .eq(authorization.costs.keys())
        {
            return Err(ApiError::internal("the worker evaluated other inputs"));
        }
        let secp = Secp256k1::new();
        let xpriv = contract.service_xpriv(&state.secret_key)?;
        let signatures = own
            .iter()
            .map(|input| {
                let path = input.keys.path;
                let children =
                    [u32::from(path.change), path.index].map(|index| ChildNumber::Normal { index });
                let pair: Keypair = xpriv
                    .derive_priv(&secp, &children)
                    .map_err(ApiError::internal)?
                    .to_keypair(&secp);
                let public_key = pair.x_only_public_key().0;
                if public_key != input.keys.service {
                    return Err(ApiError::internal("service key mismatch"));
                }
                let message = Message::from_digest(spend.sighash(input.index)?);
                let signature = secp.sign_schnorr(&message, &pair);
                secp.verify_schnorr(&signature, &message, &public_key)
                    .map_err(ApiError::internal)?;
                log::info!(
                    "Signed transaction: network={} txid={} input={} cmr={} \
                     public_key={public_key} execution_cost_milliweight={}",
                    contract.network(),
                    spend.summary().txid,
                    input.index,
                    contract.cmr(),
                    authorization.costs[&input.index],
                );
                Ok(InputSignature {
                    input: input.index,
                    public_key: public_key.to_string(),
                    signature: signature.to_string(),
                })
            })
            .collect::<Result<_, ApiError>>()?;
        Ok(SignResponse {
            summary: spend.summary().clone(),
            costs: authorization.costs,
            signatures,
        })
    }
    let sign = || {
        state.public.check(&request.contract)?;
        let contract = Contract::with_cmr(request.contract.clone(), authorization.cmr)?;
        match contract.chain() {
            Chain::Bitcoin => run::<bitcoin::Spend>(state, &contract, request, authorization),
            Chain::Liquid => run::<liquid::Spend>(state, &contract, request, authorization),
        }
    };
    reply("sign", sign())
}

pub fn routes(state: SignerState) -> Router {
    let mut router = Router::new();
    for chain in [Chain::Bitcoin, Chain::Liquid] {
        let path = |operation: &str| format!("{}/{chain}/{operation}", api::PREFIX);
        router = router
            .route(
                &path("capabilities"),
                get(move |State(state): State<SignerState>| async move {
                    let public = &state.public;
                    let plugin = public.jet_plugin(chain);
                    Json(Capabilities {
                        custom_jets: plugin.map(|file| file.jets.clone()).unwrap_or_default(),
                        ..Capabilities::new(public.network(chain), public.service_key.to_string())
                    })
                }),
            )
            .route(
                &path("contract"),
                post(
                    move |State(state): State<SignerState>,
                          _: WorkAvailable,
                          Json(request): Json<ContractRequest>| {
                        dispatch(
                            chain,
                            state,
                            request.contract.network,
                            Job::Contract(request),
                        )
                    },
                ),
            )
            .route(
                &path("evaluate"),
                post(
                    move |State(state): State<SignerState>,
                          _: WorkAvailable,
                          Json(request): Json<TransactionRequest>| {
                        dispatch(
                            chain,
                            state,
                            request.contract.network,
                            Job::Evaluate(request),
                        )
                    },
                ),
            )
            .route(
                &path("sign"),
                post(
                    move |State(state): State<SignerState>,
                          _: WorkAvailable,
                          Json(request): Json<TransactionRequest>| {
                        dispatch(chain, state, request.contract.network, Job::Sign(request))
                    },
                ),
            );
    }
    router
        .route(
            &format!("{}/version", api::PREFIX),
            get(|| async { Json(json!({ "version": env!("CARGO_PKG_VERSION") })) }),
        )
        .route(&format!("{}/policy/{{*rest}}", api::PREFIX), any(removed))
        .route_layer(middleware::from_fn_with_state(
            state.work.request_timeout(),
            crate::work::request_deadline,
        ))
        .layer(DefaultBodyLimit::max(MAX_BODY_BYTES))
        .with_state(state)
}

async fn dispatch(chain: Chain, state: SignerState, network: Network, job: Job) -> Response {
    if network.chain() != chain {
        let error = format!("{network} contracts use the {} path", network.chain());
        return reply::<()>(
            "request",
            Err(ApiError::new(
                StatusCode::BAD_REQUEST,
                "wrong_network",
                error,
            )),
        )
        .into_response();
    }
    worker::dispatch(state, job).await
}

/// `bitcoin-policy-v1` and `liquid-policy-v1` clients.
async fn removed() -> Response {
    let body = ErrorResponse {
        error: "bitcoin-policy-v1 and liquid-policy-v1 were removed; use bitcoin-native or \
                liquid-native. Coins in old contracts need a 0.1 service or their recovery path"
            .into(),
        code: "profile_removed".into(),
    };
    (StatusCode::GONE, Json(body)).into_response()
}

#[cfg(test)]
mod tests;

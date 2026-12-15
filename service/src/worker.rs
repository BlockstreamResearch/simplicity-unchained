//! Runs each job that decodes an untrusted program in its own short-lived process.
//!
//! Upstream program decoding recurses on nested types, and its type inference can take
//! exponential time and memory even for programs of a few dozen bytes. A stack overflow
//! or a failed allocation aborts the whole process and a running thread cannot be
//! stopped, so neither an input limit nor a blocking thread contains such a program.
//! A child process can crash, or be killed at the deadline, without affecting the signer.
//!
//! The worker receives only public data over its stdin and never the signing key, so a
//! memory-safety bug reached by a hostile program cannot read the key from the worker's
//! memory. To sign, the worker reports whether the policy accepts the transaction; the
//! service then derives what it signs from the original request. The worker's verdict is
//! trusted, but it can affect only the request that the worker was started for.
//!
//! The worker answers on stdout with a three-digit HTTP status followed by the JSON body,
//! and logs to stderr.

use std::{
    io::{Read, Write},
    os::unix::process::ExitStatusExt,
    process::ExitStatus,
    str::FromStr,
};

use axum::{
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};
use serde::{Deserialize, Serialize};
use simplicity::bitcoin::secp256k1::XOnlyPublicKey;
use simplicity_unchained_policy::liquid;
#[cfg(not(test))]
use tokio::{io::AsyncWriteExt, process::Command};

use crate::{
    handlers::{PublicState, SignerState, liquid_policy, policy},
    work::WorkError,
};

/// Data memory that one job may use. The heaviest admissible request needs about 10 MiB.
#[cfg(target_os = "linux")]
const MAX_WORKER_MEMORY_BYTES: libc::rlim_t = 256 * 1024 * 1024;
/// Backstop for a worker that outlives the service. The service's own deadline is shorter.
const MAX_WORKER_CPU_SECONDS: libc::rlim_t = 10;

#[derive(Serialize, Deserialize)]
pub(crate) enum Job {
    BitcoinTweak(policy::TweakRequest),
    BitcoinPrepare(policy::TransactionRequest),
    BitcoinEvaluate(policy::TransactionRequest),
    LiquidTweak(liquid_policy::TweakRequest),
    LiquidPrepare(liquid_policy::TransactionRequest),
    LiquidEvaluate(liquid_policy::TransactionRequest),
    /// Evaluates the policy for a transaction that the service then signs.
    Authorize(SignRequest),
}

#[derive(Serialize, Deserialize)]
pub(crate) enum SignRequest {
    Bitcoin(policy::TransactionRequest),
    Liquid(liquid_policy::TransactionRequest),
}

/// The worker's verdict that a policy accepts the requested transaction.
#[derive(Serialize, Deserialize)]
pub(crate) struct Authorization {
    /// Commitment of the accepted program. The signing key is tweaked with it.
    pub cmr: [u8; 32],
    pub execution_cost_milliweight: u32,
}

impl Job {
    fn execute(self, state: &PublicState) -> Reply {
        match self {
            Self::BitcoinTweak(request) => policy::tweak_reply(state, request),
            Self::BitcoinPrepare(request) => policy::prepare_reply(state, request),
            Self::BitcoinEvaluate(request) => policy::evaluate_reply(state, request),
            Self::LiquidTweak(request) => liquid_policy::tweak_reply(state, &request),
            Self::LiquidPrepare(request) => liquid_policy::prepare_reply(state, &request),
            Self::LiquidEvaluate(request) => liquid_policy::evaluate_reply(state, &request),
            Self::Authorize(SignRequest::Bitcoin(request)) => {
                policy::authorize_reply(state, &request)
            }
            Self::Authorize(SignRequest::Liquid(request)) => {
                liquid_policy::authorize_reply(state, &request)
            }
        }
    }
}

impl SignRequest {
    fn sign(self, state: &SignerState, authorization: &Authorization) -> Reply {
        match self {
            Self::Bitcoin(request) => policy::sign_reply(state, &request, authorization),
            Self::Liquid(request) => liquid_policy::sign_reply(state, &request, authorization),
        }
    }
}

/// A finished HTTP reply, kept as bytes so that it can cross the process boundary.
#[derive(Debug)]
pub(crate) struct Reply {
    status: StatusCode,
    body: Vec<u8>,
}

impl Reply {
    pub(crate) fn json(status: StatusCode, body: &impl Serialize) -> Self {
        Self {
            status,
            body: serde_json::to_vec(body).expect("replies contain only JSON-compatible fields"),
        }
    }

    fn into_output(self) -> Vec<u8> {
        [self.status.as_str().as_bytes(), &self.body].concat()
    }

    fn from_output(mut output: Vec<u8>) -> Option<Self> {
        let status = StatusCode::from_bytes(output.get(..3)?).ok()?;
        output.drain(..3);
        Some(Self {
            status,
            body: output,
        })
    }
}

impl IntoResponse for Reply {
    fn into_response(self) -> Response {
        (
            self.status,
            [(header::CONTENT_TYPE, "application/json")],
            self.body,
        )
            .into_response()
    }
}

/// Everything a worker receives. It must never contain the signing key.
#[derive(Serialize, Deserialize)]
struct Envelope<J> {
    base_public_key: String,
    bitcoin_network: String,
    liquid_network: liquid::Network,
    job: J,
}

impl Envelope<&Job> {
    fn new<'a>(state: &PublicState, job: &'a Job) -> Envelope<&'a Job> {
        Envelope {
            base_public_key: state.base_key.to_string(),
            bitcoin_network: policy::configured_network(state).1.to_owned(),
            liquid_network: state.liquid_network,
            job,
        }
    }
}

/// Admits a fully received request, runs it in a worker process and signs if requested.
pub(crate) async fn dispatch(state: SignerState, job: Job) -> Response {
    match run(state, job).await {
        Ok(reply) => reply.into_response(),
        Err(error) => error.into_response(),
    }
}

async fn run(state: SignerState, job: Job) -> Result<Reply, WorkError> {
    let permit = state.work.acquire().await?;
    let input = serde_json::to_vec(&Envelope::new(&state.public, &job))
        .map_err(|error| WorkError::WorkerFailed(error.to_string()))?;
    let output = permit.run_process(run_process(input)).await?;
    let reply = Reply::from_output(output)
        .ok_or_else(|| WorkError::WorkerFailed("malformed worker reply".to_owned()))?;
    match job {
        Job::Authorize(request) if reply.status == StatusCode::OK => {
            let authorization: Authorization = serde_json::from_slice(&reply.body)
                .map_err(|error| WorkError::WorkerFailed(error.to_string()))?;
            permit
                .run(move || request.sign(&state, &authorization))
                .await
        }
        _ => Ok(reply),
    }
}

/// Unit tests run in the test harness, which has no `worker` subcommand, so they skip only
/// the process itself. tests/isolation.rs covers every operation using the real binary.
#[cfg(test)]
async fn run_process(input: Vec<u8>) -> Result<Vec<u8>, WorkError> {
    tokio::task::spawn_blocking(move || execute(&input))
        .await
        .map_err(|error| WorkError::WorkerFailed(error.to_string()))?
        .map_err(WorkError::WorkerFailed)
}

#[cfg(not(test))]
async fn run_process(input: Vec<u8>) -> Result<Vec<u8>, WorkError> {
    let failed = |error: std::io::Error| WorkError::WorkerFailed(error.to_string());
    let mut child = Command::new(std::env::current_exe().map_err(failed)?)
        .arg("worker")
        .env_clear()
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::inherit())
        // Ctrl-C signals the whole foreground group, but jobs in progress should finish.
        .process_group(0)
        // Timeouts and client disconnects drop this future, which must stop the work.
        .kill_on_drop(true)
        .spawn()
        .map_err(failed)?;
    let mut stdin = child.stdin.take().expect("stdin is piped");
    // The worker reads all of its input before writing, so this cannot deadlock.
    stdin.write_all(&input).await.map_err(failed)?;
    drop(stdin);
    let output = child.wait_with_output().await.map_err(failed)?;
    exit_result(output.status)?;
    Ok(output.stdout)
}

/// A stack overflow, failed allocation or resource limit stops the worker with a signal.
/// Any other failure, including a panic, is an exit code and means a fault in the service.
fn exit_result(status: ExitStatus) -> Result<(), WorkError> {
    match status.signal() {
        // Sent by whoever is stopping the service, for example systemd.
        Some(libc::SIGTERM | libc::SIGINT) => Err(WorkError::WorkerFailed(status.to_string())),
        Some(_) => Err(WorkError::ProgramCrashed(status.to_string())),
        None if status.success() => Ok(()),
        None => Err(WorkError::WorkerFailed(status.to_string())),
    }
}

/// Entry point of the `worker` subcommand.
pub(crate) fn main() -> Result<(), String> {
    limit_resources().map_err(|error| format!("Failed to limit worker resources: {error}"))?;
    let mut input = Vec::new();
    std::io::stdin()
        .lock()
        .read_to_end(&mut input)
        .map_err(|error| format!("Failed to read worker job: {error}"))?;
    let output = execute(&input)?;
    let mut stdout = std::io::stdout().lock();
    stdout
        .write_all(&output)
        .and_then(|()| stdout.flush())
        .map_err(|error| format!("Failed to write worker reply: {error}"))
}

fn execute(input: &[u8]) -> Result<Vec<u8>, String> {
    let envelope: Envelope<Job> =
        serde_json::from_slice(input).map_err(|error| format!("Invalid worker job: {error}"))?;
    let state = PublicState {
        base_key: XOnlyPublicKey::from_str(&envelope.base_public_key)
            .map_err(|error| format!("Invalid worker base key: {error}"))?,
        bitcoin_network: envelope.bitcoin_network.parse()?,
        liquid_network: envelope.liquid_network,
    };
    Ok(envelope.job.execute(&state).into_output())
}

fn limit_resources() -> std::io::Result<()> {
    let set = |resource, limit| {
        let limit = libc::rlimit {
            rlim_cur: limit,
            rlim_max: limit,
        };
        // SAFETY: `limit` is a valid rlimit that outlives the call.
        match unsafe { libc::setrlimit(resource, &limit) } {
            0 => Ok(()),
            _ => Err(std::io::Error::last_os_error()),
        }
    };
    // Hostile programs can crash workers at will and must not fill the disk with core files.
    set(libc::RLIMIT_CORE, 0)?;
    set(libc::RLIMIT_CPU, MAX_WORKER_CPU_SECONDS)?;
    // Counts writable memory rather than address space. Other systems do not enforce it;
    // there only the deadline bounds memory growth.
    #[cfg(target_os = "linux")]
    set(
        libc::RLIMIT_DATA,
        data_memory_in_use()? + MAX_WORKER_MEMORY_BYTES,
    )?;
    Ok(())
}

/// Emulators for other architectures reserve hundreds of MiB before the worker starts.
#[cfg(target_os = "linux")]
fn data_memory_in_use() -> std::io::Result<libc::rlim_t> {
    // The sixth field of statm is the size of data and stack in pages.
    let pages: libc::rlim_t = std::fs::read_to_string("/proc/self/statm")?
        .split_whitespace()
        .nth(5)
        .and_then(|pages| pages.parse().ok())
        .ok_or_else(|| std::io::Error::other("unexpected /proc/self/statm contents"))?;
    // SAFETY: sysconf has no preconditions.
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    let page_size = libc::rlim_t::try_from(page_size).map_err(std::io::Error::other)?;
    Ok(pages * page_size)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replies_round_trip_and_truncated_output_is_rejected() {
        let output = Reply::json(StatusCode::UNPROCESSABLE_ENTITY, &"rejected").into_output();
        let reply = Reply::from_output(output).unwrap();
        assert_eq!(reply.status, StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(reply.body, b"\"rejected\"");
        for output in [&b""[..], b"20", b"abc{}"] {
            assert!(Reply::from_output(output.to_vec()).is_none());
        }
    }

    #[test]
    fn workers_never_receive_the_signing_key() {
        let key = hex::encode([0xcd; 32]);
        let state = SignerState::new(
            &key,
            simplicity_unchained_core::BitcoinNetwork::Testnet4,
            Default::default(),
            crate::work::WorkPool::for_tests(),
        )
        .unwrap();
        let job = Job::Authorize(SignRequest::Bitcoin(policy::TransactionRequest {
            profile_hash: String::new(),
            network: String::new(),
            program: String::new(),
            redeem_script_hex: String::new(),
            psbt_hex: String::new(),
            input_index: 0,
            user_pubkey: String::new(),
            user_leaf_hash_hex: String::new(),
            witness: None,
        }));
        let input = serde_json::to_vec(&Envelope::new(&state.public, &job)).unwrap();
        // Byte arrays would appear as JSON numbers: 0xcd is 205.
        let text = String::from_utf8(input.clone()).unwrap();
        assert!(!text.contains(&key) && !text.contains("205,205"));
        assert!(!input.windows(32).any(|bytes| bytes == [0xcd; 32]));
        assert!(text.contains(&state.public.base_key.to_string()));
    }

    #[test]
    fn only_crashes_are_blamed_on_the_program() {
        // Raw wait statuses: a signal number, or an exit code in the next byte.
        let result = |raw| exit_result(ExitStatus::from_raw(raw));
        assert!(result(0).is_ok());
        for signal in [libc::SIGABRT, libc::SIGSEGV, libc::SIGKILL, libc::SIGXCPU] {
            assert!(matches!(result(signal), Err(WorkError::ProgramCrashed(_))));
        }
        for fault in [1 << 8, 101 << 8, libc::SIGTERM, libc::SIGINT] {
            assert!(matches!(result(fault), Err(WorkError::WorkerFailed(_))));
        }
    }
}

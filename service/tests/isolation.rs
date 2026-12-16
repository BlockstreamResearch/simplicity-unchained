//! Runs hostile requests against the real service binary, including its worker processes.

mod common;
#[path = "../../policy/tests/common/mod.rs"]
mod contracts;
#[path = "../../client/tests/liquid_coins/mod.rs"]
mod liquid_coins;
#[path = "../../client/tests/plugin_files/mod.rs"]
mod plugin_files;

use std::{
    collections::BTreeMap,
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};

use common::{ServiceProcess, configuration, test_directory, write_configuration};
use contracts::{ACCOUNT, SERVICE, USER, contract};
use liquid_coins::{LiquidWallet, usdt};
use serde_json::{Value, json};
use simplicity_unchained_client::{
    AccountKey, AsyncCosigner, Chain, CheckedSpend, Contract, ContractSpec, Cosigner, Error,
    Network, Path, Policy, Summary,
    bitcoin::{self, Amount, OutPoint, SpendBuilder, Txid},
    kernel::simplicity::{
        base64::{Engine as _, engine::general_purpose::STANDARD},
        bitcoin::hashes::Hash,
    },
};

const KEY: [u8; 32] = [SERVICE; 32];
const BITCOIN: Network = Network::Testnet4;
const LIQUID: Network = Network::LiquidTestnet;

struct Service {
    process: ServiceProcess,
    client: ServiceClient,
}

impl std::ops::Deref for Service {
    type Target = ServiceClient;

    fn deref(&self) -> &ServiceClient {
        &self.client
    }
}

struct ServiceClient {
    address: SocketAddr,
}

/// Debug builds run Liquid proofs and overflow the stack too slowly for the default deadline.
const SLOW_WORKERS: &str = "worker_timeout_ms = 5000\n";

impl Service {
    /// Starts the service with additional configuration `options`.
    fn start(key: &[u8; 32], options: &str) -> Self {
        let directory = test_directory();
        let file = write_configuration(
            directory.path(),
            &(configuration(&hex::encode(key), 0) + options),
        );
        let mut process = ServiceProcess::spawn(directory.path(), Some(file.path()));
        let address = process.wait_until_listening();
        Self {
            process,
            client: ServiceClient { address },
        }
    }

    fn assert_available(&mut self) {
        assert!(
            self.process.0.try_wait().unwrap().is_none(),
            "service exited"
        );
        for network in [BITCOIN, LIQUID] {
            let path = format!("{}/capabilities", network.chain());
            assert_eq!(self.request("GET", &path, "").0, 200);
            assert_eq!(self.derive(network, &UNIT_PROGRAM).0, 200);
        }
    }

    /// Stops the service and checks that its log records one signature per contract input.
    fn assert_signatures_logged(&mut self, contract: &Contract, summary: &Summary) {
        let log = self.process.stop(Duration::from_secs(5));
        let records: Vec<_> = log
            .lines()
            .filter(|line| line.contains("Signed transaction"))
            .collect();
        let own = summary.inputs.iter().filter(|input| input.path.is_some());
        assert_eq!(records.len(), own.count(), "{log}");
        for (index, record) in records.iter().enumerate() {
            for expected in [
                format!("network={} ", contract.network()),
                format!("txid={} ", summary.txid),
                format!("input={index} "),
                format!("cmr={} ", contract.cmr()),
            ] {
                assert!(record.contains(&expected), "{expected}: {record}");
            }
        }
        assert!(!log.contains(&hex::encode(KEY)));
    }
}

impl ServiceClient {
    fn connect(&self) -> TcpStream {
        let stream = TcpStream::connect(self.address).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(15)))
            .unwrap();
        stream
    }

    fn request(&self, method: &str, path: &str, body: &str) -> (u16, Value) {
        let mut stream = self.connect();
        write!(
            stream,
            "{method} /simplicity-unchained/{path} HTTP/1.1\r\nHost: localhost\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .unwrap();
        let mut response = String::new();
        stream.read_to_string(&mut response).unwrap();
        let (head, body) = response.split_once("\r\n\r\n").unwrap();
        let status = head.split(' ').nth(1).unwrap().parse().unwrap();
        (status, serde_json::from_str(body).unwrap())
    }

    /// Asks the service to derive a contract with this program.
    fn derive(&self, network: Network, program: &[u8]) -> (u16, Value) {
        let mut spec = contracts::spec(network, "fn main() {}");
        spec.program = STANDARD.encode(program);
        let body = json!({ "contract": spec }).to_string();
        self.request("POST", &format!("{}/contract", network.chain()), &body)
    }

    fn origin(&self) -> String {
        format!("http://{}", self.address)
    }
}

/// One `unit` node: length 1 (`0`), then `01001`.
const UNIT_PROGRAM: [u8; 1] = [0b0010_0100];

/// Minimal encoder for the bit-level program format.
#[derive(Default)]
struct Program(Vec<bool>);

impl Program {
    fn bits(mut self, value: usize, count: u32) -> Self {
        self.0.extend((0..count).rev().map(|i| value >> i & 1 == 1));
        self
    }

    fn natural(mut self, mut value: usize) -> Self {
        let mut suffixes = Vec::new();
        while value > 1 {
            let length = value.ilog2();
            suffixes.push((value - (1 << length), length));
            value = length as usize;
        }
        self.0.extend(suffixes.iter().map(|_| true));
        self.0.push(false);
        for (value, length) in suffixes.into_iter().rev() {
            self = self.bits(value, length);
        }
        self
    }

    fn bytes(self) -> Vec<u8> {
        self.0
            .chunks(8)
            .map(|chunk| {
                chunk
                    .iter()
                    .enumerate()
                    .fold(0, |byte, (i, &bit)| byte | u8::from(bit) << (7 - i))
            })
            .collect()
    }
}

/// `comp witness (take (take (... unit)))`: nested types overflow the stack of a debug build.
fn deeply_nested_program() -> Vec<u8> {
    const DEPTH: usize = 100_000;
    let mut program = Program::default()
        .natural(DEPTH + 3)
        .bits(0b0111, 4)
        .bits(0b01001, 5);
    for _ in 0..DEPTH {
        program = program.bits(0b00110, 5).natural(1);
    }
    program
        .bits(0b00000, 5)
        .natural(DEPTH + 2)
        .natural(1)
        .bytes()
}

/// Repeatedly pairs a node with itself: exponential type inference from a few dozen bytes.
fn exponential_program() -> Vec<u8> {
    const DOUBLINGS: usize = 60;
    let mut program = Program::default().natural(DOUBLINGS + 2).bits(0b01001, 5);
    for _ in 0..DOUBLINGS {
        program = program.bits(0b00010, 5).natural(1).natural(1);
    }
    // Compose with the shared `unit`, which forces the types to be walked.
    program
        .bits(0b00000, 5)
        .natural(1)
        .natural(DOUBLINGS + 1)
        .bytes()
}

#[test]
fn programs_that_crash_the_decoder_fail_only_their_own_request() {
    let mut service = Service::start(&KEY, SLOW_WORKERS);
    let program = deeply_nested_program();
    for network in [BITCOIN, LIQUID] {
        let (status, error) = service.derive(network, &program);
        // A slow machine can reach the deadline before the overflow.
        assert!(
            (status == 422 && error["code"] == "resource_limit") || status == 504,
            "{status} {error}"
        );
        service.assert_available();
    }
}

#[test]
fn clients_looping_endless_programs_do_not_starve_other_requests() {
    // One more than the slots, so that a queue forms. A job then waits for one deadline,
    // which must stay below the one-second queue limit.
    const ATTACKERS: usize = 3;
    let mut service = Service::start(&KEY, "worker_slots = 2\nworker_timeout_ms = 700\n");
    let program = exponential_program();
    assert!(program.len() < 100);
    let attacking = AtomicBool::new(true);
    thread::scope(|scope| {
        for _ in 0..ATTACKERS {
            scope.spawn(|| {
                while attacking.load(Ordering::Relaxed) {
                    let status = service.derive(BITCOIN, &program).0;
                    // Under memory pressure the worker can be stopped before the deadline.
                    assert!([504, 422].contains(&status), "{status}");
                }
            });
        }
        thread::sleep(Duration::from_millis(100));
        let statuses: Vec<_> = (0..10)
            .map(|_| service.derive(LIQUID, &UNIT_PROGRAM).0)
            .collect();
        attacking.store(false, Ordering::Relaxed);
        // Every request must get its turn. On an overloaded machine, a few can still miss
        // the worker deadline after that.
        assert!(!statuses.contains(&503), "{statuses:?}");
        let served = statuses.iter().filter(|&&status| status == 200).count();
        assert!(served >= 7, "{statuses:?}");
    });
    service.assert_available();
}

#[test]
fn stalled_clients_do_not_block_requests_and_are_disconnected() {
    let mut service = Service::start(&KEY, "");
    let started = Instant::now();
    let mut stalled = Vec::new();
    for partial in [
        "POST /simplicity-unchained/bitcoin/sign HTTP/1.1\r\nHost: localhost\r\n\
         Content-Type: application/json\r\nContent-Length: 1000\r\n\r\n{",
        "GET /simplicity-unchained/version HTTP/1.1\r\nHost: localhost\r\nX-Partial: ",
        "",
    ] {
        for _ in 0..4 {
            let mut stream = service.connect();
            stream.write_all(partial.as_bytes()).unwrap();
            stalled.push(stream);
        }
    }
    thread::sleep(Duration::from_millis(200));
    service.assert_available();
    assert!(started.elapsed() < Duration::from_secs(4));
    for mut stream in stalled {
        // Panics on a read timeout, that is, if the service keeps the connection open.
        stream.read_to_end(&mut Vec::new()).unwrap();
    }
    assert!(started.elapsed() < Duration::from_secs(14));
}

const FEE_POLICY: &str = "fn main() { assert!(jet::le_64(jet::fee(), 1000)); }";
const LIQUID_POLICY: &str = "fn main() {
    let lbtc: ExplicitAsset = 0x499a818545f6bae39fc03b637f2a4e1e64e590cac1bc3a6f6d71aa4443654c14;
    assert!(jet::le_64(jet::total_fee(lbtc), 1000));
}";
const NONE: BTreeMap<usize, Vec<u8>> = BTreeMap::new();

fn bitcoin_spend(contract: &Contract, pay: u64) -> bitcoin::Spend {
    let coins = [Path::receive(1), Path::change(2)].map(|path| bitcoin::Coin {
        outpoint: OutPoint::new(Txid::from_byte_array([path.index as u8; 32]), 0),
        path,
        value: Amount::from_sat(50_000),
    });
    let address = bitcoin::address(contract, Path::receive(9)).unwrap();
    let psbt = SpendBuilder::new(contract, coins)
        .pay(&address, Amount::from_sat(pay))
        .build()
        .unwrap();
    bitcoin::Spend::new(contract, psbt).unwrap()
}

#[test]
fn the_sdk_cosigns_bitcoin_transactions() {
    let mut service = Service::start(&KEY, SLOW_WORKERS);
    let contract = contract(BITCOIN, FEE_POLICY);
    let cosigner = Cosigner::new(&service.origin()).unwrap();
    cosigner.check(&contract).unwrap();
    let mut spend = cosigner
        .cosign(&contract, bitcoin_spend(&contract, 99_500), &NONE)
        .unwrap();
    let user = AccountKey::from_seed(&[USER; 32], BITCOIN, ACCOUNT).unwrap();
    user.sign(&mut spend).unwrap();
    spend.finalize().unwrap();
    service.assert_signatures_logged(&contract, spend.summary());
}

#[tokio::test]
async fn the_async_client_works_too() {
    let service = Service::start(&KEY, SLOW_WORKERS);
    let contract = contract(BITCOIN, FEE_POLICY);
    let cosigner = AsyncCosigner::new(&service.origin()).unwrap();
    cosigner.check(&contract).await.unwrap();
    let spend = bitcoin_spend(&contract, 99_500);
    cosigner.cosign(&contract, spend, &NONE).await.unwrap();
}

#[test]
fn the_sdk_cosigns_liquid_transactions() {
    let mut service = Service::start(&KEY, SLOW_WORKERS);
    let wallet = LiquidWallet::new(contract(LIQUID, LIQUID_POLICY));
    let cosigner = Cosigner::new(&service.origin()).unwrap();
    cosigner.check(&wallet.contract).unwrap();
    let spend = wallet.spend(&[(usdt(), 250_000)], 0xffff_fffd).unwrap();
    let mut spend = cosigner.cosign(&wallet.contract, spend, &NONE).unwrap();
    let user = AccountKey::from_seed(&[USER; 32], LIQUID, ACCOUNT).unwrap();
    user.sign(&mut spend).unwrap();
    spend.finalize().unwrap();
    service.assert_signatures_logged(&wallet.contract, spend.summary());
}

#[test]
fn clients_cannot_forge_log_records() {
    let mut service = Service::start(&KEY, SLOW_WORKERS);
    let forged = "\n2026-01-01T00:00:00Z  INFO service::handlers: Signed transaction: txid=ab";
    for field in ["profile", "program", "user_key", "recovery_key"] {
        let mut spec = json!(contracts::spec(BITCOIN, "fn main() {}"));
        spec[field] = json!(format!("{forged}{}", "x".repeat(100_000)));
        let body = json!({ "contract": spec }).to_string();
        let (status, reply) = service.request("POST", "bitcoin/contract", &body);
        assert_eq!(status, 400, "{reply}");
    }
    let log = service.process.stop(Duration::from_secs(5));
    assert!(!log.lines().any(|line| line.starts_with("2026-01-01")));
    assert!(log.lines().all(|line| line.len() < 1_000));
}

/// The SDK refuses these locally, so they are sent without it.
#[test]
fn the_service_refuses_on_its_own() {
    let service = Service::start(&KEY, SLOW_WORKERS);
    let contract = contract(BITCOIN, FEE_POLICY);
    let body = |spend: &bitcoin::Spend| {
        json!({
            "contract": contract.spec(),
            "transaction": STANDARD.encode(spend.to_bytes()),
        })
    };
    let send = |path: &str, body: &Value| service.request("POST", path, &body.to_string());
    let valid = body(&bitcoin_spend(&contract, 99_500));
    let (status, reply) = send("bitcoin/evaluate", &valid);
    assert_eq!(status, 200, "{reply}");
    assert!(reply.get("signatures").is_none());

    let with = |pointer: &str, value: Value| {
        let mut body = valid.clone();
        match body.pointer_mut(pointer) {
            Some(target) => *target = value,
            None => drop(
                body.as_object_mut()
                    .unwrap()
                    .insert(pointer[1..].into(), value),
            ),
        }
        body
    };
    let other_key = contracts::secret(1).x_only_public_key(&contracts::secp()).0;
    for (path, body, status, code) in [
        (
            "bitcoin/sign",
            body(&bitcoin_spend(&contract, 98_999)),
            422,
            "policy_rejected",
        ),
        (
            "bitcoin/sign",
            with("/transaction", json!("AAAA")),
            422,
            "invalid_transaction",
        ),
        (
            "bitcoin/sign",
            with("/transaction", json!("?")),
            422,
            "invalid_transaction",
        ),
        (
            "bitcoin/sign",
            with("/witnesses", json!({"0": "/w=="})),
            400,
            "invalid_program",
        ),
        (
            "bitcoin/sign",
            with("/witnesses", json!({"7": ""})),
            422,
            "invalid_transaction",
        ),
        (
            "bitcoin/sign",
            with("/contract/program", json!("////")),
            400,
            "invalid_program",
        ),
        (
            "bitcoin/sign",
            with("/contract/service_key", json!(other_key.to_string())),
            400,
            "wrong_service_key",
        ),
        (
            "bitcoin/sign",
            with("/contract/network", json!("signet")),
            400,
            "wrong_network",
        ),
        (
            "bitcoin/sign",
            with("/contract/profile", json!("bitcoin-policy-v1")),
            400,
            "invalid_contract",
        ),
        ("liquid/sign", valid.clone(), 400, "wrong_network"),
        ("policy/bitcoin/sign", valid.clone(), 410, "profile_removed"),
    ] {
        let (actual, reply) = send(path, &body);
        assert_eq!(
            (actual, &reply["code"]),
            (status, &json!(code)),
            "{path} {reply}"
        );
        assert!(reply.get("signatures").is_none());
    }
    // Another contract's addresses aren't recognized.
    let (status, _) = send(
        "bitcoin/sign",
        &with("/contract/recovery_delay", json!({"blocks": 1})),
    );
    assert_eq!(status, 422);
}

#[test]
fn clients_notice_the_wrong_service() {
    let service = Service::start(&[0x55; 32], SLOW_WORKERS);
    let contract = contract(BITCOIN, FEE_POLICY);
    let cosigner = Cosigner::new(&service.origin()).unwrap();
    assert!(matches!(
        cosigner.check(&contract),
        Err(Error::Untrusted(_))
    ));
    let error = cosigner.cosign(&contract, bitcoin_spend(&contract, 99_500), &NONE);
    assert!(matches!(
        error.err(),
        Some(Error::Service { status: 400, .. })
    ));
}

#[test]
fn stopping_finishes_requests_in_progress_and_closes_idle_connections() {
    let mut service = Service::start(&KEY, "worker_timeout_ms = 1500\n");
    let mut idle = service.connect();
    thread::scope(|scope| {
        // Keeps a worker busy until its deadline, after the stop signal.
        let request = scope.spawn({
            let service = ServiceClient {
                address: service.address,
            };
            move || service.derive(BITCOIN, &exponential_program()).0
        });
        thread::sleep(Duration::from_millis(500));
        let log = service.process.stop(Duration::from_secs(5));
        assert!(log.contains("SIGTERM") && log.contains("Service stopped"));
        assert!([504, 422].contains(&request.join().unwrap()));
    });
    assert_eq!(idle.read(&mut [0]).unwrap(), 0);
    assert!(TcpStream::connect(service.address).is_err());
}

/// Configuration that runs the chain's test plugin.
fn with_plugin(chain: Chain) -> String {
    format!(
        "{SLOW_WORKERS}jet_plugin = {:?}\n",
        plugin_files::path(chain)
    )
}

fn custom_contract(network: Network, body: &str) -> Contract {
    plugin_files::load(network.chain());
    let policy = Policy::compile(network.chain(), &format!("fn main() {{ {body} }}")).unwrap();
    Contract::from_spec(ContractSpec {
        program: policy.program_base64(),
        ..contracts::spec(network, "fn main() {}")
    })
    .unwrap()
}

const CUSTOM: &str =
    "assert!(jet::eq_64(jet::divide(42, 6), 7)); assert!(jet::lt_32(60, jet::tx_size()));";

#[test]
fn bitcoin_contracts_can_use_custom_jets() {
    let mut service = Service::start(&KEY, &with_plugin(Chain::Bitcoin));
    let cosigner = Cosigner::new(&service.origin()).unwrap();
    let capabilities = |chain: &str| {
        let (_, reply) = service.request("GET", &format!("{chain}/capabilities"), "");
        reply["custom_jets"].clone()
    };
    assert_eq!(capabilities("bitcoin")[2], "divide");
    assert_eq!(capabilities("liquid"), Value::Null);
    // Contracts with standard jets work next to them.
    for contract in [
        custom_contract(BITCOIN, CUSTOM),
        contracts::contract(BITCOIN, FEE_POLICY),
    ] {
        cosigner.check(&contract).unwrap();
        let spend = bitcoin_spend(&contract, 99_500);
        let mut spend = cosigner.cosign(&contract, spend, &NONE).unwrap();
        let user = AccountKey::from_seed(&[USER; 32], BITCOIN, ACCOUNT).unwrap();
        user.sign(&mut spend).unwrap();
        spend.finalize().unwrap();
    }
    service.assert_available();
}

#[test]
fn liquid_contracts_can_use_custom_jets() {
    let mut service = Service::start(&KEY, &with_plugin(Chain::Liquid));
    let cosigner = Cosigner::new(&service.origin()).unwrap();
    let wallet = LiquidWallet::new(custom_contract(LIQUID, CUSTOM));
    cosigner.check(&wallet.contract).unwrap();
    let spend = wallet.spend(&[(usdt(), 250_000)], 0xffff_fffd).unwrap();
    cosigner.cosign(&wallet.contract, spend, &NONE).unwrap();
    service.assert_available();
}

#[test]
fn a_jet_that_never_returns_fails_only_its_own_request() {
    let options = with_plugin(Chain::Bitcoin).replace("5000", "1500");
    let mut service = Service::start(&KEY, &options);
    let contract = custom_contract(BITCOIN, "jet::never_return();");
    let body = json!({
        "contract": contract.spec(),
        "transaction": STANDARD.encode(bitcoin_spend(&contract, 99_500).to_bytes()),
    });
    let (status, reply) = service.request("POST", "bitcoin/sign", &body.to_string());
    assert_eq!(
        (status, &reply["code"]),
        (504, &json!("timeout")),
        "{reply}"
    );
    service.assert_available();
}

#[test]
fn services_without_the_jets_refuse_the_contract() {
    let mut service = Service::start(&KEY, SLOW_WORKERS);
    let contract = custom_contract(BITCOIN, CUSTOM);
    let cosigner = Cosigner::new(&service.origin()).unwrap();
    let spend = bitcoin_spend(&contract, 99_500);
    for error in [
        cosigner.check(&contract).unwrap_err(),
        cosigner.cosign(&contract, spend, &NONE).err().unwrap(),
    ] {
        assert!(
            matches!(&error, Error::Service { status: 400, code: Some(code), .. }
                if code == "invalid_program"),
            "{error}"
        );
    }
    service.assert_available();
}

/// The operator trusted the file that was there at the start.
#[test]
fn a_replaced_plugin_is_not_loaded() {
    let directory = test_directory();
    let path = directory.path().join("plugin");
    std::fs::copy(plugin_files::path(Chain::Bitcoin), &path).unwrap();
    let mut service = Service::start(&KEY, &format!("{SLOW_WORKERS}jet_plugin = {path:?}\n"));
    assert_eq!(service.derive(BITCOIN, &UNIT_PROGRAM).0, 200);
    std::fs::remove_file(&path).unwrap();
    std::fs::copy(plugin_files::path(Chain::Liquid), &path).unwrap();
    assert_eq!(service.derive(BITCOIN, &UNIT_PROGRAM).0, 500);
    assert_eq!(service.derive(LIQUID, &UNIT_PROGRAM).0, 200);
    let log = service.process.stop(Duration::from_secs(5));
    assert!(!log.contains(&hex::encode(KEY)));
}

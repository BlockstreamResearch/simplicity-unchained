//! Runs hostile requests against the real service binary, including its worker processes.

mod common;
#[allow(dead_code)]
mod liquid_fixture {
    include!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../policy/tests/common/liquid.rs"
    ));
}

use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use common::{ServiceProcess, configuration, test_directory, write_configuration};
use serde_json::{Value, json};
use simplicity::bitcoin::{
    Amount, OutPoint, Psbt, ScriptBuf, TapNodeHash, Transaction, TxIn, TxOut, XOnlyPublicKey,
    absolute::LockTime,
    hashes::Hash,
    key::Keypair,
    secp256k1::{Message, Secp256k1, SecretKey, schnorr::Signature},
    transaction::Version,
};
use simplicity_unchained_core::policy::PreparedPolicy;
use simplicity_unchained_policy::{self as policy, bitcoin::Network, liquid};

const KEY: [u8; 32] = [0xcd; 32];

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
        for profile in ["bitcoin", "liquid"] {
            let (status, _) = self.request("GET", &format!("{profile}/capabilities"), "");
            assert_eq!(status, 200);
            assert_eq!(self.tweak(profile, &UNIT_PROGRAM).0, 200);
        }
    }

    /// Stops the service and checks that its log records the one `signed` response.
    fn assert_one_signature_logged(&mut self, network: &str, txid: &str, signed: &Value) {
        let log = self.process.stop(Duration::from_secs(5));
        let records: Vec<_> = log
            .lines()
            .filter(|line| line.contains("Signed transaction"))
            .collect();
        assert_eq!(records.len(), 1, "{log}");
        let text = |value: &Value| value.as_str().unwrap().to_owned();
        for expected in [
            format!("network={network} "),
            format!("txid={txid} "),
            "input=0 ".to_owned(),
            format!("cmr={} ", text(&signed["context"]["cmr"])),
            format!("public_key={} ", text(&signed["public_key_hex"])),
            format!(
                "execution_cost_milliweight={}",
                signed["execution_cost_milliweight"]
            ),
        ] {
            assert!(records[0].contains(&expected), "{expected}: {}", records[0]);
        }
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
            "{method} /simplicity-unchained/policy/{path} HTTP/1.1\r\nHost: localhost\r\n\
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

    fn tweak(&self, profile: &str, program: &[u8]) -> (u16, Value) {
        let (hash, network) = match profile {
            "bitcoin" => (policy::profile_hash(), "testnet4"),
            _ => (liquid::profile_hash(), "liquidtestnet"),
        };
        let body = json!({
            "profile_hash": hex::encode(hash),
            "network": network,
            "program": STANDARD.encode(program),
            "redeem_script_hex": "",
        });
        self.request("POST", &format!("{profile}/tweak"), &body.to_string())
    }

    /// Checks every transaction operation and returns the `sign` response.
    fn assert_policy_operations(&self, profile: &str, body: &Value, context: &Value) -> Value {
        let request = |operation: &str, body: &Value| {
            self.request("POST", &format!("{profile}/{operation}"), &body.to_string())
        };
        let mut rejected = body.clone();
        rejected["user_leaf_hash_hex"] = json!(hex::encode([0x99; 32]));
        for operation in ["prepare", "evaluate", "sign"] {
            let (status, error) = request(operation, &rejected);
            assert_eq!(status, 422, "{operation}: {error}");
            assert!(error.get("signature_hex").is_none());
        }
        let [prepared, evaluated, signed] = ["prepare", "evaluate", "sign"].map(|operation| {
            let (status, reply) = request(operation, body);
            assert_eq!(status, 200, "{operation}: {reply}");
            assert_eq!(&reply["context"], context, "{operation}");
            reply
        });
        assert!(prepared.get("execution_cost_milliweight").is_none());
        assert_eq!(evaluated["accepted"], true);
        assert!(evaluated.get("signature_hex").is_none());
        assert_eq!(
            signed["execution_cost_milliweight"],
            evaluated["execution_cost_milliweight"]
        );
        signed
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
    for profile in ["bitcoin", "liquid"] {
        let (status, error) = service.tweak(profile, &program);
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
                    let status = service.tweak("bitcoin", &program).0;
                    // Under memory pressure the worker can be stopped before the deadline.
                    assert!([504, 422].contains(&status), "{status}");
                }
            });
        }
        thread::sleep(Duration::from_millis(100));
        let statuses: Vec<_> = (0..10)
            .map(|_| service.tweak("liquid", &UNIT_PROGRAM).0)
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
        "POST /simplicity-unchained/policy/bitcoin/sign HTTP/1.1\r\nHost: localhost\r\n\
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

#[test]
fn bitcoin_operations_work_through_workers() {
    let secp = Secp256k1::new();
    let x_only = |secret: [u8; 32]| -> XOnlyPublicKey {
        Keypair::from_secret_key(&secp, &SecretKey::from_slice(&secret).unwrap())
            .x_only_public_key()
            .0
    };
    let (base, user) = (x_only(KEY), x_only([0x33; 32]));
    let recovery = TapNodeHash::from_byte_array([0x42; 32]);
    let cmr = simplicity_unchained_core::policy::policy_cmr(&UNIT_PROGRAM).unwrap();
    let funding = policy::cooperative_output(
        base,
        cmr.to_byte_array(),
        &[],
        Network::Testnet4,
        user,
        recovery,
    )
    .unwrap();
    let transaction = |previous_output, value, script_pubkey| Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output,
            ..TxIn::default()
        }],
        output: vec![TxOut {
            value: Amount::from_sat(value),
            script_pubkey,
        }],
    };
    let parent = transaction(OutPoint::null(), 100_000, funding.script_pubkey);
    let mut psbt = Psbt::from_unsigned_tx(transaction(
        OutPoint::new(parent.compute_txid(), 0),
        90_000,
        ScriptBuf::new_p2tr(&secp, user, None),
    ))
    .unwrap();
    psbt.inputs[0].witness_utxo = Some(parent.output[0].clone());
    psbt.inputs[0].non_witness_utxo = Some(parent);
    let expected = PreparedPolicy::new(
        &UNIT_PROGRAM,
        &psbt,
        0,
        &[],
        Network::Testnet4,
        base,
        user,
        recovery,
    )
    .unwrap();

    let mut service = Service::start(&KEY, SLOW_WORKERS);
    let signed = service.assert_policy_operations(
        "bitcoin",
        &json!({
            "profile_hash": hex::encode(policy::profile_hash()),
            "network": "testnet4",
            "program": STANDARD.encode(UNIT_PROGRAM),
            "redeem_script_hex": "",
            "psbt_hex": hex::encode(psbt.serialize()),
            "input_index": 0,
            "user_pubkey": user.to_string(),
            "user_leaf_hash_hex": hex::encode(recovery.to_byte_array()),
            "witness": "",
        }),
        &serde_json::to_value(expected.summary()).unwrap(),
    );
    let signature =
        Signature::from_slice(&hex::decode(signed["signature_hex"].as_str().unwrap()).unwrap())
            .unwrap();
    secp.verify_schnorr(
        &signature,
        &Message::from_digest(expected.context().sighash()),
        &expected.context().service_pubkey(),
    )
    .unwrap();
    service.assert_one_signature_logged(
        "testnet4",
        &psbt.unsigned_tx.compute_txid().to_string(),
        &signed,
    );
}

#[test]
fn liquid_operations_work_through_workers() {
    use liquid::elements::encode::{deserialize, serialize};

    let fixture = liquid_fixture::Fixture::new();
    let expected = liquid::PreparedPolicy::new(
        &fixture.program,
        &fixture.pset,
        0,
        &fixture.data,
        fixture.network,
        fixture.base,
        fixture.user,
        fixture.recovery,
    )
    .unwrap();
    let mut service = Service::start(&fixture.base_secret.secret_bytes(), SLOW_WORKERS);
    let signed = service.assert_policy_operations(
        "liquid",
        &json!({
            "profile_hash": hex::encode(liquid::profile_hash()),
            "network": fixture.network.name(),
            "program": STANDARD.encode(&fixture.program),
            "redeem_script_hex": hex::encode(&fixture.data),
            "pset_hex": hex::encode(serialize(&fixture.pset)),
            "input_index": 0,
            "user_pubkey": fixture.user.to_string(),
            "user_leaf_hash_hex": hex::encode(fixture.recovery.to_byte_array()),
            "witness": "",
        }),
        &serde_json::to_value(expected.summary()).unwrap(),
    );
    let pset = deserialize(&hex::decode(signed["pset_hex"].as_str().unwrap()).unwrap()).unwrap();
    // Checks every signature in the PSET against the locally derived key and sighash.
    expected.context().revalidate(&pset).unwrap();
    assert_eq!(pset.inputs()[0].tap_script_sigs.len(), 1);
    service.assert_one_signature_logged(
        fixture.network.name(),
        &expected.context().tx().txid().to_string(),
        &signed,
    );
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
            move || service.tweak("bitcoin", &exponential_program()).0
        });
        thread::sleep(Duration::from_millis(500));
        let log = service.process.stop(Duration::from_secs(5));
        assert!(log.contains("SIGTERM") && log.contains("Service stopped"));
        assert!([504, 422].contains(&request.join().unwrap()));
    });
    assert_eq!(idle.read(&mut [0]).unwrap(), 0);
    assert!(TcpStream::connect(service.address).is_err());
}

//! The whole user journey with the real binary, against a local server that stands in for
//! Esplora and the co-signing service.

#[path = "../../client/tests/bitcoin_coins/mod.rs"]
mod bitcoin_coins;
#[path = "../../policy/tests/common/mod.rs"]
mod common;
#[path = "../../client/tests/liquid_coins/mod.rs"]
mod liquid_coins;
#[path = "../../client/tests/plugin_files/mod.rs"]
mod plugin_files;

use std::{
    collections::BTreeMap,
    io::{BufRead, BufReader, Read, Write},
    net::{TcpListener, TcpStream},
    path::{Path as FilePath, PathBuf},
    process::Command,
    sync::{Arc, Mutex},
    thread,
};

use bitcoin_coins::payment;
use common::{SERVICE, secp, secret};
use liquid_coins::{LiquidWallet, usdt};
use serde_json::{Value, json};
use simplicity_unchained_client::{
    Chain, CheckedSpend, Contract, Network, Path,
    api::{
        Capabilities, ContractRequest, ContractResponse, InputSignature, SignResponse,
        TransactionRequest,
    },
    bitcoin,
    kernel::simplicity::{
        bitcoin::{
            bip32::ChildNumber,
            constants::genesis_block,
            hashes::{Hash, sha256},
            secp256k1::Message,
        },
        elements::encode::serialize,
    },
    liquid,
};
use tempfile::TempDir;

/// Liquid coins by script hash, as Esplora describes them.
type Coins = Arc<Mutex<BTreeMap<String, Vec<Value>>>>;

/// The server's newest block and its median time.
const TIP: (u64, u64) = (100_000, 1_800_000_000);

#[derive(Clone, Default)]
struct Server {
    coins: Coins,
    transactions: Arc<Mutex<BTreeMap<String, String>>>,
    /// Bitcoin transactions as BDK reads them.
    bitcoin: Arc<Mutex<Vec<Value>>>,
    broadcast: Arc<Mutex<Vec<String>>>,
}

impl Server {
    fn start(&self) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let server = self.clone();
        thread::spawn(move || {
            for stream in listener.incoming() {
                let server = server.clone();
                thread::spawn(move || server.answer(stream.unwrap()));
            }
        });
        format!("http://{address}")
    }

    /// Adds a coin that confirmed long ago.
    fn fund(&self, script: &[u8], txid: String, vout: u32) {
        self.fund_at(script, txid, vout, 50_000);
    }

    fn fund_at(&self, script: &[u8], txid: String, vout: u32, height: u64) {
        let hash = sha256::Hash::hash(script);
        let mut coins = self.coins.lock().unwrap();
        let status = json!({
            "confirmed": true,
            "block_height": height,
            "block_time": TIP.1 - (TIP.0 - height) * 600,
        });
        let coin = json!({ "txid": txid, "vout": vout, "status": status });
        coins.entry(hash.to_string()).or_default().push(coin);
    }

    /// Pays Bitcoin scripts in a transaction that confirmed long ago.
    fn fund_bitcoin(&self, outputs: &[(bitcoin::ScriptBuf, u64)]) {
        let transaction = payment(outputs);
        let output = |script: &bitcoin::ScriptBuf, value: u64| json!({ "value": value, "scriptpubkey": script.to_hex_string() });
        let outputs = outputs.iter().map(|(script, value)| output(script, *value));
        let height = 50_000;
        self.bitcoin.lock().unwrap().push(json!({
            "txid": transaction.compute_txid().to_string(),
            "version": 2,
            "locktime": 0,
            "size": 100,
            "weight": 400,
            "fee": 0,
            "vin": [{
                "txid": transaction.input[0].previous_output.txid.to_string(),
                "vout": 0,
                "prevout": output(&Default::default(), 0),
                "scriptsig": "",
                "sequence": transaction.input[0].sequence.0,
                "is_coinbase": false,
            }],
            "vout": outputs.collect::<Vec<_>>(),
            "status": {
                "confirmed": true,
                "block_height": height,
                "block_hash": block_hash(height),
                "block_time": TIP.1 - (TIP.0 - height) * 600,
            },
        }));
    }

    fn bitcoin_transactions(&self, script_hash: &str) -> Vec<Value> {
        let pays = |output: &Value| {
            let script = hex::decode(output["scriptpubkey"].as_str().unwrap()).unwrap();
            sha256::Hash::hash(&script).to_string() == script_hash
        };
        let transactions = self.bitcoin.lock().unwrap();
        let related = |tx: &&Value| tx["vout"].as_array().unwrap().iter().any(pays);
        transactions.iter().filter(related).cloned().collect()
    }

    fn answer(&self, mut stream: TcpStream) {
        let mut reader = BufReader::new(stream.try_clone().unwrap());
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let mut parts = line.split(' ');
        let (method, path) = (
            parts.next().unwrap().to_owned(),
            parts.next().unwrap().to_owned(),
        );
        let mut length = 0;
        loop {
            let mut header = String::new();
            reader.read_line(&mut header).unwrap();
            if header.trim().is_empty() {
                break;
            }
            if let Some(value) = header.to_lowercase().strip_prefix("content-length:") {
                length = value.trim().parse().unwrap();
            }
        }
        let mut body = vec![0; length];
        reader.read_exact(&mut body).unwrap();
        let reply = self.route(&method, &path, &body);
        // Public Esplora servers refuse long lists.
        let status = match reply.matches("\"vout\"").count() {
            // As mempool.space does.
            _ if path.ends_with("/fee-estimates") => "203 Non-Authoritative Information",
            0..=500 => "200 OK",
            _ => "400 Bad Request",
        };
        write!(
            stream,
            "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
            reply.len()
        )
        .unwrap();
    }

    fn route(&self, method: &str, path: &str, body: &[u8]) -> String {
        let parts: Vec<_> = path.trim_matches('/').split('/').collect();
        match (method, &parts[..]) {
            ("GET", ["simplicity-unchained", chain, "capabilities"]) => {
                let network = match *chain {
                    "bitcoin" => Network::Testnet4,
                    _ => Network::LiquidTestnet,
                };
                serde_json::to_string(&Capabilities::new(network, service_key())).unwrap()
            }
            ("POST", ["simplicity-unchained", _, "contract"]) => {
                let request: ContractRequest = serde_json::from_slice(body).unwrap();
                plugin_files::load(request.contract.network.chain());
                let contract = Contract::from_spec(request.contract).unwrap();
                serde_json::to_string(&ContractResponse {
                    cmr: contract.cmr().to_string(),
                    descriptor: contract.descriptor(),
                })
                .unwrap()
            }
            ("POST", ["simplicity-unchained", "bitcoin", "sign"]) => cosign::<bitcoin::Spend>(body),
            ("POST", ["simplicity-unchained", "liquid", "sign"]) => cosign::<liquid::Spend>(body),
            ("GET", ["scripthash", hash]) => {
                let used = u64::from(self.coins.lock().unwrap().contains_key(*hash));
                json!({ "chain_stats": { "tx_count": used }, "mempool_stats": { "tx_count": 0 } })
                    .to_string()
            }
            ("GET", ["scripthash", hash, "utxo"]) => {
                json!(self.coins.lock().unwrap()[*hash]).to_string()
            }
            ("GET", ["scripthash", hash, "txs"]) => {
                json!(self.bitcoin_transactions(hash)).to_string()
            }
            ("GET", ["blocks", "tip", "hash"]) => block_hash(TIP.0),
            ("GET", ["blocks"]) => json!([block(TIP.0)]).to_string(),
            ("GET", ["block", _]) => block(TIP.0).to_string(),
            ("GET", ["block-height", height]) => block_hash(height.parse().unwrap()),
            ("GET", ["tx", txid, "hex"]) => self.transactions.lock().unwrap()[*txid].clone(),
            ("GET", ["fee-estimates"]) => json!({ "1": 9.0, "6": 2.0, "144": 1.0 }).to_string(),
            ("POST", ["tx"]) => {
                let transaction = String::from_utf8(body.to_vec()).unwrap();
                self.broadcast.lock().unwrap().push(transaction);
                "00".repeat(32)
            }
            _ => panic!("unexpected request {method} {path}"),
        }
    }
}

fn block_hash(height: u64) -> String {
    match height {
        0 => genesis_block(bitcoin::bdk_wallet::bitcoin::Network::Testnet4)
            .block_hash()
            .to_string(),
        _ => format!("{height:064x}"),
    }
}

fn block(height: u64) -> Value {
    json!({
        "id": block_hash(height),
        "height": height,
        "version": 2,
        "timestamp": TIP.1,
        "tx_count": 1,
        "size": 100,
        "weight": 400,
        "merkle_root": "00".repeat(32),
        "previousblockhash": block_hash(height - 1),
        "mediantime": TIP.1,
        "nonce": 0,
        "bits": 0,
        "difficulty": 1.0,
    })
}

fn service_key() -> String {
    secret(SERVICE).x_only_public_key(&secp()).0.to_string()
}

/// What the service does, without its process isolation.
fn cosign<S: CheckedSpend>(body: &[u8]) -> String {
    let secp = secp();
    let request: TransactionRequest = serde_json::from_slice(body).unwrap();
    let contract = Contract::from_spec(request.contract.clone()).unwrap();
    let spend = S::from_bytes(&contract, &request.transaction().unwrap()).unwrap();
    let service = contract.service_xpriv(&secret(SERVICE)).unwrap();
    let signatures = spend.own_inputs().iter().map(|input| {
        let path = [u32::from(input.keys.path.change), input.keys.path.index]
            .map(|index| ChildNumber::Normal { index });
        let key = service.derive_priv(&secp, &path).unwrap().to_keypair(&secp);
        let message = Message::from_digest(spend.sighash(input.index).unwrap());
        InputSignature {
            input: input.index,
            public_key: key.x_only_public_key().0.to_string(),
            signature: secp.sign_schnorr(&message, &key).to_string(),
        }
    });
    serde_json::to_string(&SignResponse {
        summary: spend.summary().clone(),
        costs: spend.evaluate_all(&request.witnesses().unwrap()).unwrap(),
        signatures: signatures.collect(),
    })
    .unwrap()
}

struct Shell {
    directory: TempDir,
}

impl Shell {
    fn new() -> Self {
        Self {
            directory: TempDir::new().unwrap(),
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.directory.path().join(name)
    }

    fn output(&self, arguments: &[&str]) -> Result<String, String> {
        let output = Command::new(env!("CARGO_BIN_EXE_simplicity-unchained"))
            .args(arguments)
            .current_dir(self.directory.path())
            .output()
            .unwrap();
        match output.status.success() {
            true => Ok(String::from_utf8(output.stdout).unwrap()),
            false => Err(String::from_utf8(output.stderr).unwrap()),
        }
    }

    fn run(&self, arguments: &[&str]) -> Value {
        let output = self
            .output(arguments)
            .unwrap_or_else(|error| panic!("{arguments:?}: {error}"));
        serde_json::from_str(&output).unwrap_or(Value::String(output))
    }

    fn save(&self, name: &str, value: &Value) {
        let text = value.as_str().map_or(value.to_string(), str::to_owned);
        std::fs::write(self.path(name), text).unwrap();
    }

    /// Creates keys, a policy and a contract file.
    fn contract(&self, network: &str, rules: &[&str]) -> Contract {
        for seed in ["user.seed", "recovery.seed"] {
            self.run(&["key-new", seed]);
        }
        let key = |seed| {
            let shown = self.run(&["key-show", seed, "--network", network]);
            shown["key"].as_str().unwrap().to_owned()
        };
        let program = self.run(&[&["rules", "--network", network], rules].concat());
        self.save("policy.simf", &program);
        self.run(&[
            "contract-new",
            "--network",
            network,
            "--source",
            "policy.simf",
            "--service-key",
            &service_key(),
            "--user-key",
            &key("user.seed"),
            "--recovery-key",
            &key("recovery.seed"),
            "--recovery-intervals",
            "5000",
            "--out",
            "contract.json",
        ]);
        read_contract(&self.path("contract.json"))
    }
}

fn read_contract(path: &FilePath) -> Contract {
    Contract::from_json(&std::fs::read_to_string(path).unwrap()).unwrap()
}

#[test]
fn bitcoin_journey() {
    let server = Server::default();
    let url = server.start();
    let shell = Shell::new();
    let contract = shell.contract("testnet4", &["--limit", "60000", "--wait-blocks", "10"]);
    let check = ["check", "--contract", "contract.json", "--service", &url];
    assert_eq!(shell.run(&check)["ok"], true);

    let script = |path| bitcoin::output(&contract, path).unwrap().script_pubkey;
    server.fund_bitcoin(&[
        (script(Path::receive(0)), 70_000),
        (script(Path::receive(7)), 30_000),
    ]);
    let source = ["--contract", "contract.json", "--esplora", &url];
    let coins = shell.run(&[&["coins"], &source[..]].concat());
    assert_eq!(coins["coins"].as_array().unwrap().len(), 2);

    let payee = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx";
    let pay = |amount: u32, sequence: &str| {
        let to = format!("{payee}:{amount}");
        let arguments = [
            &["pay"],
            &source[..],
            &["--to", &to, "--sequence", sequence],
        ]
        .concat();
        shell.save("payment.json", &shell.run(&arguments));
        let review = [
            "review",
            "--contract",
            "contract.json",
            "--transaction",
            "payment.json",
        ];
        shell.run(&review)
    };
    assert_eq!(pay(59_000, "10")["policy"]["accepts"], true);
    assert_eq!(pay(60_000, "10")["policy"]["accepts"], false);
    let early = pay(50_000, "9");
    assert_eq!(early["policy"]["accepts"], false);
    let cosign = [
        "cosign",
        "--contract",
        "contract.json",
        "--transaction",
        "payment.json",
        "--service",
        &url,
        "--seed",
        "user.seed",
    ];
    assert!(
        shell
            .output(&cosign)
            .unwrap_err()
            .contains("policy rejected")
    );

    let summary = pay(50_000, "10")["summary"].clone();
    // Policies can rely on this order.
    assert_eq!(summary["outputs"][0]["value"], 50_000);
    assert_eq!(summary["outputs"][1]["path"], "1/0");
    // Esplora's estimate for six blocks is 2 sat/vB.
    let fee = summary["fee"].as_u64().unwrap();
    assert!((380..400).contains(&fee), "{fee}");
    let signed = shell.run(&cosign);
    assert_eq!(signed["txid"], summary["txid"]);
    shell.save("signed.json", &signed);
    shell.run(&["broadcast", "signed.json", "--esplora", &url]);
    assert_eq!(
        server.broadcast.lock().unwrap()[..],
        [signed["transaction_hex"].as_str().unwrap().to_owned()]
    );

    let recover = |seed| {
        let arguments = ["--recovery-seed", seed, "--to", payee];
        shell.output(&[&["recover"], &source[..], &arguments].concat())
    };
    let recovered: Value = serde_json::from_str(&recover("recovery.seed").unwrap()).unwrap();
    let transaction = hex::decode(recovered["transaction_hex"].as_str().unwrap()).unwrap();
    let transaction: bitcoin::Transaction =
        simplicity_unchained_client::kernel::simplicity::bitcoin::consensus::deserialize(
            &transaction,
        )
        .unwrap();
    assert_eq!((transaction.input.len(), transaction.output.len()), (2, 1));
    assert!(recover("user.seed").unwrap_err().contains("recovery key"));
}

#[test]
fn liquid_journey() {
    let server = Server::default();
    let url = server.start();
    let shell = Shell::new();
    let asset = usdt().to_string();
    let contract = shell.contract(
        "liquidtestnet",
        &["--limit", "1000", "--limit", &format!("500:{asset}")],
    );
    let wallet = LiquidWallet::new(contract.clone());
    let address = ["address", "--contract", "contract.json", "--path", "0/3"];
    let expected = liquid::address(&contract, Path::receive(3)).unwrap();
    assert_eq!(shell.run(&address)["address"], expected.to_string());

    for coin in &wallet.coins {
        let txid = coin.outpoint.txid.to_string();
        let script = coin.output.script_pubkey.as_bytes();
        server.fund(script, txid.clone(), coin.outpoint.vout);
        let transaction = hex::encode(serialize(&wallet.funding));
        server
            .transactions
            .lock()
            .unwrap()
            .insert(txid, transaction);
    }
    let source = ["--contract", "contract.json", "--esplora", &url];
    let coins = shell.run(&[&["coins"], &source[..]].concat());
    assert_eq!(coins["coins"][0]["asset"].as_str().unwrap().len(), 64);
    assert_eq!(coins["coins"].as_array().unwrap().len(), 2);

    let payee = LiquidWallet::payee(42).to_string();
    let pay = |amount| {
        let to = format!("{payee}:{amount}:{asset}");
        let arguments = [&["pay"], &source[..], &["--to", &to, "--fee-rate", "0.1"]].concat();
        shell.save("payment.json", &shell.run(&arguments));
        let cosign = [
            "cosign",
            "--contract",
            "contract.json",
            "--transaction",
            "payment.json",
            "--service",
            &url,
            "--seed",
            "user.seed",
        ];
        shell.output(&cosign)
    };
    let signed: Value = serde_json::from_str(&pay(500).unwrap()).unwrap();
    assert!(signed["transaction_hex"].as_str().unwrap().len() > 1_000);
    assert!(pay(501).unwrap_err().contains("policy rejected"));

    let arguments = [
        "--recovery-seed",
        "recovery.seed",
        "--to",
        &payee,
        "--fee-rate",
        "0.1",
    ];
    let recovered = shell.run(&[&["recover"], &source[..], &arguments].concat());
    assert_eq!(recovered["delay"], json!({ "intervals": 5000 }));
}

#[test]
fn an_address_with_too_many_coins_does_not_hide_the_others() {
    let server = Server::default();
    let url = server.start();
    let shell = Shell::new();
    let wallet = LiquidWallet::new(shell.contract("liquidtestnet", &["--limit", "60000"]));
    let coin = &wallet.coins[0];
    let txid = coin.outpoint.txid.to_string();
    let transaction = hex::encode(serialize(&wallet.funding));
    let mut transactions = server.transactions.lock().unwrap();
    transactions.insert(txid.clone(), transaction);
    drop(transactions);
    let script = coin.output.script_pubkey.as_bytes();
    server.fund(script, txid, coin.outpoint.vout);
    let crowded = liquid::output(&wallet.contract, Path::receive(0)).unwrap();
    for vout in 0..501 {
        server.fund(crowded.script_pubkey.as_bytes(), "01".repeat(32), vout);
    }
    let coins = shell.run(&["coins", "--contract", "contract.json", "--esplora", &url]);
    assert_eq!(coins["coins"].as_array().unwrap().len(), 1);
    assert_eq!(coins["unlisted"], json!(["0/0"]));
}

#[test]
fn policies_with_custom_jets() {
    let server = Server::default();
    let url = server.start();
    let shell = Shell::new();
    // Creates the keys. Its contract isn't used.
    shell.contract("testnet4", &["--limit", "1000"]);
    let plugin = plugin_files::path(Chain::Bitcoin).display().to_string();
    let source = "fn main() {
        let amounts: u32 = witness::PARTS;
        assert!(jet::eq_32(amounts, 7));
        assert!(jet::lt_32(60, jet::tx_size()));
    }";
    shell.save("custom.simf", &json!(source));
    let witness = json!({ "PARTS": { "value": "7", "type": "u32" } });
    shell.save("custom.wit", &witness);
    let key = |seed| {
        let shown = shell.run(&["key-show", seed, "--network", "testnet4"]);
        shown["key"].as_str().unwrap().to_owned()
    };
    let create = |options: &[&str], network: &str, out: &str| {
        let service = service_key();
        let (user, recovery) = (key("user.seed"), key("recovery.seed"));
        let mut arguments = vec!["contract-new", "--network", network, "--source"];
        arguments.extend([
            "custom.simf",
            "--service-key",
            &service,
            "--user-key",
            &user,
        ]);
        arguments.extend(["--recovery-key", &recovery, "--recovery-blocks", "144"]);
        arguments.extend(["--out", out]);
        arguments.extend(options);
        shell.output(&arguments)
    };
    assert!(
        create(&[], "testnet4", "none.json")
            .unwrap_err()
            .contains("tx_size")
    );
    create(&["--jets", &plugin], "testnet4", "custom.json").unwrap();
    plugin_files::load(Chain::Bitcoin);
    let contract = read_contract(&shell.path("custom.json"));
    let output = bitcoin::output(&contract, Path::receive(0)).unwrap();
    server.fund_bitcoin(&[(output.script_pubkey, 90_000)]);
    let jets = ["--jets", plugin.as_str()];
    let with_jets = |arguments: &[&str]| shell.run(&[arguments, &jets].concat());
    let check = ["check", "--contract", "custom.json", "--service", &url];
    assert_eq!(with_jets(&check)["ok"], true);
    // Without the plugin, nothing shows that the file's program belongs to the address.
    let address = ["address", "--contract", "custom.json"];
    let error = shell.output(&address).unwrap_err();
    assert!(error.contains("with --jets"), "{error}");
    assert!(with_jets(&address)["address"].is_string());
    let payee = "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx";
    let payment = with_jets(&[
        "pay",
        "--contract",
        "custom.json",
        "--esplora",
        &url,
        "--to",
        &format!("{payee}:10000"),
    ]);
    shell.save("payment.json", &payment);
    let cosign = [
        "cosign",
        "--contract",
        "custom.json",
        "--transaction",
        "payment.json",
        "--source",
        "custom.simf",
        "--witness",
        "custom.wit",
        "--service",
        &url,
        "--seed",
        "user.seed",
    ];
    let error = shell.output(&cosign).unwrap_err();
    assert!(error.contains("with --jets"), "{error}");
    let signed = with_jets(&cosign);
    assert!(signed["transaction_hex"].is_string());
    // Recovery doesn't need the plugin.
    let recovered = shell.run(&[
        "recover",
        "--contract",
        "custom.json",
        "--esplora",
        &url,
        "--recovery-seed",
        "recovery.seed",
        "--to",
        payee,
    ]);
    assert_eq!(recovered["coins_left"], 0);
}

/// Anyone can send coins that cost more to spend than they're worth.
#[test]
fn dust_does_not_raise_the_recovery_fee() {
    let server = Server::default();
    let url = server.start();
    let shell = Shell::new();
    let contract = shell.contract("testnet4", &["--limit", "60000"]);
    let script = bitcoin::output(&contract, Path::receive(0)).unwrap();
    let mut coins = vec![(script.script_pubkey.clone(), 500_000)];
    coins.extend(vec![(script.script_pubkey, 330); 199]);
    server.fund_bitcoin(&coins);
    let recover = |rate| {
        let mut arguments = vec!["recover", "--contract", "contract.json", "--esplora", &url];
        arguments.extend(["--recovery-seed", "recovery.seed"]);
        arguments.extend(["--to", "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx"]);
        arguments.extend(["--fee-rate", rate]);
        let recovered = shell.run(&arguments);
        let number = |name: &str| recovered[name].as_u64().unwrap();
        (number("fee"), number("dust"), number("coins_left"))
    };
    let (fee, dust, left) = recover("50");
    assert!(fee < 8_000, "{fee}");
    assert_eq!((dust, left), (199, 0));
    assert_eq!(recover("1").1, 0);
}

/// Someone sends many coins of a limited and of worthless assets.
#[test]
fn liquid_recovery_with_many_coins() {
    use simplicity_unchained_client::kernel::simplicity::elements::{
        LockTime, TxIn, TxOut,
        confidential::{self, Asset, Nonce},
    };
    let shell = Shell::new();
    let contract = shell.contract("liquidtestnet", &["--limit", "1000"]);
    let script = liquid::output(&contract, Path::receive(0))
        .unwrap()
        .script_pubkey;
    let lbtc = Network::LiquidTestnet.fee_asset().unwrap();
    let recover = |coins: &[(liquid::AssetId, usize, u64)], assets: &[&str]| {
        let transaction = liquid::Transaction {
            version: 2,
            lock_time: LockTime::ZERO,
            input: vec![TxIn::default()],
            output: coins
                .iter()
                .flat_map(|(asset, count, value)| {
                    let output = TxOut {
                        asset: Asset::Explicit(*asset),
                        value: confidential::Value::Explicit(*value),
                        nonce: Nonce::Null,
                        script_pubkey: script.clone(),
                        witness: Default::default(),
                    };
                    std::iter::repeat_n(output, *count)
                })
                .collect(),
        };
        let server = Server::default();
        let txid = transaction.txid().to_string();
        for vout in 0..transaction.output.len() as u32 {
            server.fund(script.as_bytes(), txid.clone(), vout);
        }
        // A fresh coin that would hold up the others.
        server.fund_at(script.as_bytes(), txid.clone(), 0, TIP.0);
        let mut transactions = server.transactions.lock().unwrap();
        transactions.insert(txid, hex::encode(serialize(&transaction)));
        drop(transactions);
        let payee = LiquidWallet::payee(42).to_string();
        let url = server.start();
        let mut arguments = vec!["recover", "--contract", "contract.json", "--esplora", &url];
        arguments.extend(["--recovery-seed", "recovery.seed", "--to", &payee]);
        arguments.extend(["--fee-rate", "0.1"]);
        arguments.extend(assets.iter().flat_map(|asset| ["--asset", asset]));
        let recovered: Value = serde_json::from_str(&shell.output(&arguments)?).unwrap();
        assert_eq!(recovered["too_young"], 1);
        let left = recovered["coins_left"].as_u64().unwrap();
        let lbtc_coins = coins[0].1;
        assert_eq!(
            recovered["warning"].is_string(),
            left > 0 && lbtc_coins == 1
        );
        Ok::<_, String>(left)
    };

    let wanted = usdt().to_string();
    let many = [(lbtc, 2, 100_000), (usdt(), 203, 1_000)];
    assert!(recover(&many, &[]).unwrap_err().contains(&wanted));
    // The second L-BTC coin stays for the fee of the next transaction.
    assert_eq!(recover(&many, &[&wanted]).unwrap(), 5);
    assert_eq!(
        recover(&[(lbtc, 1, 100_000), (usdt(), 4, 1_000)], &[]).unwrap(),
        0
    );

    let mut junk = vec![(lbtc, 1, 100_000), (usdt(), 1, 1_000)];
    let worthless = |byte| liquid::AssetId::from_byte_array([byte; 32]);
    junk.extend((1..=80).map(|byte| (worthless(byte), 1, u64::MAX / 1_000)));
    assert!(recover(&junk, &[]).unwrap_err().contains(&wanted));
    assert_eq!(recover(&junk, &[&wanted]).unwrap(), 80);
}

#[test]
fn approvals_by_other_people() {
    let server = Server::default();
    let url = server.start();
    let shell = Shell::new();
    let keys = [1, 2].map(|byte| secret(byte).x_only_public_key(&secp()).0.to_string());
    let contract = shell.contract(
        "testnet4",
        &["--approver", &keys[0], "--approver", &keys[1]],
    );
    let output = bitcoin::output(&contract, Path::receive(0)).unwrap();
    server.fund_bitcoin(&[(output.script_pubkey, 100_000)]);
    let payment = shell.run(&[
        "pay",
        "--contract",
        "contract.json",
        "--esplora",
        &url,
        "--to",
        "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx:20000",
    ]);
    shell.save("payment.json", &payment);
    let request = shell.run(&[
        "approval-request",
        "--contract",
        "contract.json",
        "--transaction",
        "payment.json",
    ]);
    shell.save("request.json", &request);
    let approve = ["approve", "--contract", "contract.json", "request.json"];
    assert_eq!(shell.run(&approve)["summary"], payment["summary"]);
    for byte in [1, 2] {
        let key = format!("{byte}.key");
        shell.save(&key, &Value::String(hex::encode([byte; 32])));
        let approval = shell.run(&[&approve[..], &["--key-file", &key]].concat());
        shell.save(&format!("{byte}.approval"), &approval);
    }
    let review = |approvals: &[&str]| {
        let mut arguments = vec![
            "review",
            "--contract",
            "contract.json",
            "--transaction",
            "payment.json",
            "--source",
            "policy.simf",
            "--approver",
            &keys[0],
            "--approver",
            &keys[1],
        ];
        for approval in approvals {
            arguments.extend(["--approval", approval]);
        }
        shell.run(&arguments)["policy"]["accepts"].clone()
    };
    assert_eq!(review(&["1.approval", "2.approval"]), true);
    assert_eq!(review(&["1.approval"]), false);
    assert_eq!(review(&[]), false);
}

#[test]
fn files_are_never_replaced_and_seeds_are_private() {
    let shell = Shell::new();
    shell.run(&["key-new", "user.seed"]);
    let seed = std::fs::read(shell.path("user.seed")).unwrap();
    let error = shell.output(&["key-new", "user.seed"]).unwrap_err();
    assert!(error.contains("must not exist yet"), "{error}");
    assert_eq!(std::fs::read(shell.path("user.seed")).unwrap(), seed);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(shell.path("user.seed"))
            .unwrap()
            .permissions();
        assert_eq!(mode.mode() & 0o777, 0o600);
    }
}

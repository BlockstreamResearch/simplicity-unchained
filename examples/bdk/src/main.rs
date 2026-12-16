//! Adds a spending policy to a BDK wallet on Testnet4. See README.md.

mod unchained;
mod wallet;

use std::{env, error::Error, fs, io::Write as _};

use bdk_esplora::esplora_client;
use bdk_wallet::{
    KeychainKind,
    bitcoin::{Amount, Network, bip32::Xpriv},
};
use serde::{Deserialize, Serialize};
use simplicity_unchained_client::Contract;

type Result<T> = std::result::Result<T, Box<dyn Error>>;

const FILE: &str = "wallet.json";

#[derive(Serialize, Deserialize)]
struct Saved {
    seed: String,
    recovery_seed: String,
    contract: String,
}

fn init(service: &str, service_key: &str) -> Result<()> {
    let (mut seed, mut recovery_seed) = ([0; 64], [0; 64]);
    getrandom::getrandom(&mut seed)?;
    getrandom::getrandom(&mut recovery_seed)?;
    let contract = unchained::create(&seed, &recovery_seed, service, service_key)?;
    let saved = Saved {
        seed: hex::encode(seed),
        recovery_seed: hex::encode(recovery_seed),
        contract: contract.to_json(),
    };
    fs::File::create_new(FILE)
        .map_err(|error| format!("can't create {FILE}: {error}"))?
        .write_all(serde_json::to_string_pretty(&saved)?.as_bytes())?;
    println!("Saved the keys and the contract in {FILE}");
    Ok(())
}

fn main() -> Result<()> {
    let service = env::var("SERVICE").unwrap_or("http://127.0.0.1:30431".into());
    let esplora = env::var("ESPLORA").unwrap_or("https://mempool.space/testnet4/api".into());
    let esplora = esplora_client::Builder::new(&esplora).build_blocking();
    let arguments: Vec<String> = env::args().skip(1).collect();
    let arguments: Vec<&str> = arguments.iter().map(String::as_str).collect();

    if let ["init", service_key] = arguments[..] {
        return init(&service, service_key);
    }
    let saved = fs::read_to_string(FILE).map_err(|_| "run `init <service key>` first")?;
    let saved: Saved = serde_json::from_str(&saved)?;
    let key = Xpriv::new_master(Network::Testnet4, &hex::decode(&saved.seed)?)?;
    let contract = Contract::from_json(&saved.contract)?;

    let mut ordinary = wallet::open(key)?;
    let mut protected = unchained::open(&contract)?;
    let address = ordinary.peek_address(KeychainKind::External, 0).address;
    let contract_address = protected.peek_address(KeychainKind::External, 0).address;

    let transaction = match arguments[..] {
        ["address"] => {
            println!("BDK wallet: {address}\nContract:   {contract_address}");
            return Ok(());
        }
        ["fund", sats] => {
            wallet::sync(&mut ordinary, &esplora)?;
            let amount = Amount::from_sat(sats.parse()?);
            wallet::pay(&mut ordinary, &key, &contract_address, amount)?
        }
        ["spend", sats] => {
            wallet::sync(&mut protected, &esplora)?;
            let amount = Amount::from_sat(sats.parse()?);
            unchained::pay(&mut protected, &key, &address, amount, &contract, &service)?
        }
        _ => return Err("commands: init, address, fund, spend".into()),
    };
    esplora.broadcast(&transaction)?;
    println!("Sent {}", transaction.compute_txid());
    Ok(())
}

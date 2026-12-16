use std::collections::HashMap;

use serde::Deserialize;

use crate::{
    Chain, Contract, Delay, Error, Path, Result, bitcoin,
    error::invalid,
    http::{base_url, read, transport},
    kernel::simplicity::{
        bitcoin::{
            Amount,
            hashes::{Hash, sha256},
        },
        elements,
    },
    liquid,
};

/// Unused addresses in a row after which a search for coins stops, by default.
const GAP: u32 = 20;

/// Blocking client of an Esplora server, such as `https://mempool.space/testnet4/api`.
///
/// It's trusted for which coins exist and are unspent, but not for what a transaction does:
/// wrong amounts make the signatures invalid.
#[derive(Clone, Debug)]
pub struct Esplora {
    http: reqwest::blocking::Client,
    base: String,
    gap: u32,
    min_age: Option<Delay>,
}

/// The confirmed coins of a contract.
#[derive(Clone, Debug)]
pub struct Coins<C> {
    pub coins: Vec<C>,
    /// How many coins were left out because of [`Esplora::min_age`].
    pub too_young: usize,
    /// Outpoints of coins that their sender blinded for someone else. They can't be spent
    /// without the sender's help. Only on Liquid.
    pub unreadable: Vec<String>,
    /// Addresses that the server refused to list, usually because they have too many coins.
    /// Try another server, or your own.
    pub unlisted: Vec<Path>,
}

/// An unspent output that an address search found.
struct Found {
    txid: String,
    vout: u32,
    path: Path,
    value: Option<u64>,
}

#[derive(Deserialize)]
struct Tip {
    height: u64,
    mediantime: u64,
}

#[derive(Deserialize)]
struct Status {
    confirmed: bool,
    block_height: Option<u64>,
    block_time: Option<u64>,
}

impl Status {
    /// Whether the next block can spend the coin with this delay.
    fn is_older(&self, delay: Delay, tip: &Tip) -> bool {
        let reached = |now: u64, since: Option<u64>, age: u64| {
            since.is_some_and(|since| since.saturating_add(age) <= now)
        };
        match delay {
            Delay::Blocks(blocks) => reached(tip.height + 1, self.block_height, blocks.into()),
            // The delay starts at the median time before the coin's block, which is always
            // earlier than the block's own time.
            Delay::Intervals(intervals) => {
                reached(tip.mediantime, self.block_time, u64::from(intervals) * 512)
            }
        }
    }
}

impl Esplora {
    pub fn new(base: &str) -> Result<Self> {
        let http = reqwest::blocking::Client::builder()
            .build()
            .map_err(transport)?;
        Self::with_client(base, http)
    }

    pub fn with_client(base: &str, http: reqwest::blocking::Client) -> Result<Self> {
        let base = base_url(base, true)?;
        Ok(Self {
            http,
            base,
            gap: GAP,
            min_age: None,
        })
    }

    /// Searches until this many addresses in a row are unused, instead of 20. If coins seem to
    /// be missing, try up to [`crate::kernel::MAX_OUTPUT_INDEX`]: co-signed transactions can't
    /// hide change at higher addresses.
    pub fn gap(mut self, addresses: u32) -> Self {
        self.gap = addresses.max(1);
        self
    }

    /// Leaves out coins that a transaction with this delay can't spend yet. One of them would
    /// hold up the whole transaction.
    pub fn min_age(mut self, delay: Delay) -> Self {
        self.min_age = Some(delay);
        self
    }

    fn text(&self, request: reqwest::blocking::RequestBuilder) -> Result<String> {
        let response = request.send().map_err(transport)?;
        let (status, body) = read(response)?;
        let text = String::from_utf8_lossy(&body).into_owned();
        match status {
            200..300 => Ok(text),
            _ => Err(Error::Service {
                status,
                code: None,
                message: text.chars().take(500).collect(),
            }),
        }
    }

    fn get<T: serde::de::DeserializeOwned>(&self, path: &str) -> Result<T> {
        let text = self.text(self.http.get(format!("{}{path}", self.base)))?;
        serde_json::from_str(&text)
            .map_err(|error| Error::Transport(format!("unreadable answer from Esplora: {error}")))
    }

    /// Searches the contract's addresses for confirmed coins.
    fn find(&self, contract: &Contract) -> Result<Coins<Found>> {
        #[derive(Deserialize)]
        struct Stats {
            tx_count: u64,
        }
        #[derive(Deserialize)]
        struct Address {
            chain_stats: Stats,
            mempool_stats: Stats,
        }
        #[derive(Deserialize)]
        struct Utxo {
            txid: String,
            vout: u32,
            status: Status,
            value: Option<u64>,
        }
        let tip: Option<Tip> = match self.min_age {
            Some(_) => {
                let hash = self.text(self.http.get(format!("{}/blocks/tip/hash", self.base)))?;
                Some(self.get(&format!("/block/{}", hash.trim()))?)
            }
            None => None,
        };
        let mut found = Coins {
            coins: Vec::new(),
            too_young: 0,
            unreadable: Vec::new(),
            unlisted: Vec::new(),
        };
        for change in [false, true] {
            let mut unused = 0;
            for index in 0.. {
                if unused == self.gap {
                    break;
                }
                let path = Path { change, index };
                let script = match contract.chain() {
                    Chain::Bitcoin => bitcoin::output(contract, path)?.script_pubkey.into_bytes(),
                    Chain::Liquid => liquid::output(contract, path)?.script_pubkey.into_bytes(),
                };
                let mut hash = sha256::Hash::hash(&script).to_byte_array();
                hash.reverse();
                let base = format!("/scripthash/{}", hex::encode(hash));
                let address: Address = self.get(&base)?;
                if address.chain_stats.tx_count + address.mempool_stats.tx_count == 0 {
                    unused += 1;
                    continue;
                }
                unused = 0;
                let utxos: Vec<Utxo> = match self.get(&format!("{base}/utxo")) {
                    Err(Error::Service { status: 400, .. }) => {
                        // Anyone can send many coins to an address. The others must stay usable.
                        found.unlisted.push(path);
                        continue;
                    }
                    result => result?,
                };
                for utxo in utxos.into_iter().filter(|utxo| utxo.status.confirmed) {
                    if let (Some(delay), Some(tip)) = (self.min_age, &tip)
                        && !utxo.status.is_older(delay, tip)
                    {
                        found.too_young += 1;
                        continue;
                    }
                    found.coins.push(Found {
                        txid: utxo.txid,
                        vout: utxo.vout,
                        path,
                        value: utxo.value,
                    });
                }
            }
        }
        Ok(found)
    }

    /// The confirmed coins of a Bitcoin contract.
    pub fn bitcoin_coins(&self, contract: &Contract) -> Result<Coins<bitcoin::Coin>> {
        let found = self.find(contract)?;
        let coins = found.coins.into_iter().map(|coin| {
            let txid = coin.txid.parse().map_err(invalid)?;
            let value = coin
                .value
                .ok_or_else(|| invalid("Esplora returned a coin without a value"))?;
            Ok(bitcoin::Coin {
                outpoint: bitcoin::OutPoint::new(txid, coin.vout),
                path: coin.path,
                value: Amount::from_sat(value),
            })
        });
        Ok(Coins {
            coins: coins.collect::<Result<_>>()?,
            too_young: found.too_young,
            unreadable: Vec::new(),
            unlisted: found.unlisted,
        })
    }

    /// The confirmed coins of a Liquid contract.
    pub fn liquid_coins(&self, contract: &Contract) -> Result<Coins<liquid::Coin>> {
        let mut transactions = HashMap::<String, liquid::Transaction>::new();
        let found = self.find(contract)?;
        let (mut coins, mut unreadable) = (Vec::new(), Vec::new());
        for found in found.coins {
            if !transactions.contains_key(&found.txid) {
                let hex = self.transaction_hex(&found.txid)?;
                let bytes = hex::decode(hex.trim()).map_err(invalid)?;
                let transaction = elements::encode::deserialize(&bytes).map_err(invalid)?;
                transactions.insert(found.txid.clone(), transaction);
            }
            let outpoint = liquid::OutPoint::new(found.txid.parse().map_err(invalid)?, found.vout);
            let transaction = &transactions[&found.txid];
            match liquid::Coin::new(contract, transaction, outpoint, found.path) {
                Ok(coin) => coins.push(coin),
                // Anyone can send such coins, so they must not block the others.
                Err(Error::Kernel(_)) => unreadable.push(outpoint.to_string()),
                Err(error) => return Err(error),
            }
        }
        Ok(Coins {
            coins,
            too_young: found.too_young,
            unreadable,
            unlisted: found.unlisted,
        })
    }

    fn transaction_hex(&self, txid: &str) -> Result<String> {
        self.text(self.http.get(format!("{}/tx/{txid}/hex", self.base)))
    }

    /// Esplora's estimate for confirmation within `blocks`, in sat/vB. At least the usual
    /// minimum of the chain.
    pub fn fee_rate(&self, chain: Chain, blocks: u16) -> Result<f64> {
        let minimum = match chain {
            Chain::Bitcoin => 1.0,
            Chain::Liquid => 0.1,
        };
        let estimates: HashMap<String, f64> = self.get("/fee-estimates")?;
        let estimate = estimates
            .iter()
            .filter_map(|(target, rate)| Some((target.parse::<u16>().ok()?, *rate)))
            .filter(|(target, rate)| *target >= blocks && rate.is_finite())
            .min_by_key(|(target, _)| *target)
            .map_or(minimum, |(_, rate)| rate);
        Ok(estimate.max(minimum))
    }

    /// Broadcasts a finalized transaction and returns its ID.
    pub fn broadcast(&self, transaction: &[u8]) -> Result<String> {
        let request = self
            .http
            .post(format!("{}/tx", self.base))
            .body(hex::encode(transaction));
        Ok(self.text(request)?.trim().to_owned())
    }
}

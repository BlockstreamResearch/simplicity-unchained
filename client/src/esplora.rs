use std::collections::{HashMap, hash_map::Entry};

use serde::Deserialize;

use crate::{
    Contract, Delay, Error, Path, Result,
    error::invalid,
    http::{base_url, read, transport},
    kernel::simplicity::{
        bitcoin::hashes::{Hash as _, sha256},
        elements,
    },
    liquid::{Coin, OutPoint, Transaction, Txid, output},
};

/// Unused addresses in a row after which a search for coins stops, by default.
const GAP: u32 = 20;

/// Blocking client of a Liquid Esplora server, such as
/// `https://blockstream.info/liquidtestnet/api`.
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
pub struct Coins {
    /// Coins that the contract can spend.
    pub coins: Vec<Coin>,
    /// How many coins were left out because of [`Esplora::min_age`].
    pub too_young: usize,
    /// Outpoints of coins that their sender blinded for someone else. They can't be spent
    /// without the sender's help.
    pub unreadable: Vec<String>,
    /// Addresses that the server refused to list, usually because they have too many coins.
    /// Try another server, or your own.
    pub unlisted: Vec<Path>,
}

/// What an address search found.
#[derive(Default)]
struct Found {
    coins: Vec<(OutPoint, Path)>,
    too_young: usize,
    unlisted: Vec<Path>,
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
    /// Connects to the API at this URL.
    pub fn new(base: &str) -> Result<Self> {
        let http = reqwest::blocking::Client::builder()
            .build()
            .map_err(transport)?;
        Self::with_client(base, http)
    }

    /// Uses your own HTTP client, for example with a proxy or a time limit.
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
    fn find(&self, contract: &Contract) -> Result<Found> {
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
        }
        let tip: Option<Tip> = match self.min_age {
            Some(_) => {
                let hash = self.text(self.http.get(format!("{}/blocks/tip/hash", self.base)))?;
                Some(self.get(&format!("/block/{}", hash.trim()))?)
            }
            None => None,
        };
        let mut found = Found::default();
        for change in [false, true] {
            let mut unused = 0;
            for index in 0.. {
                if unused == self.gap {
                    break;
                }
                let path = Path { change, index };
                let script = output(contract, path)?.script_pubkey;
                let hash = sha256::Hash::hash(script.as_bytes());
                let base = format!("/scripthash/{hash}");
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
                    let txid = utxo.txid.parse().map_err(invalid)?;
                    found.coins.push((OutPoint::new(txid, utxo.vout), path));
                }
            }
        }
        Ok(found)
    }

    /// The confirmed coins of the contract.
    pub fn coins(&self, contract: &Contract) -> Result<Coins> {
        let found = self.find(contract)?;
        let mut transactions = HashMap::<Txid, Transaction>::new();
        let (mut coins, mut unreadable) = (Vec::new(), Vec::new());
        for (outpoint, path) in found.coins {
            let transaction = match transactions.entry(outpoint.txid) {
                Entry::Occupied(entry) => entry.into_mut(),
                Entry::Vacant(entry) => entry.insert(self.transaction(&outpoint.txid)?),
            };
            match Coin::new(contract, transaction, outpoint, path) {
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

    fn transaction(&self, txid: &Txid) -> Result<Transaction> {
        let hex = self.text(self.http.get(format!("{}/tx/{txid}/hex", self.base)))?;
        let bytes = hex::decode(hex.trim()).map_err(invalid)?;
        elements::encode::deserialize(&bytes).map_err(invalid)
    }

    /// Esplora's estimate for confirmation within `blocks`, in sat/vB. At least Liquid's usual
    /// minimum.
    pub fn fee_rate(&self, blocks: u16) -> Result<f64> {
        const MINIMUM: f64 = 0.1;
        let estimates: HashMap<String, f64> = self.get("/fee-estimates")?;
        let estimate = estimates
            .iter()
            .filter_map(|(target, rate)| Some((target.parse::<u16>().ok()?, *rate)))
            .filter(|(target, rate)| *target >= blocks && rate.is_finite())
            .min_by_key(|(target, _)| *target)
            .map_or(MINIMUM, |(_, rate)| rate);
        Ok(estimate.max(MINIMUM))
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

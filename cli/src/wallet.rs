//! Bitcoin contracts, through BDK.

use std::collections::BTreeMap;

use anyhow::{Context as _, Result, bail, ensure};
use bdk_esplora::{
    EsploraExt as _,
    esplora_client::{BlockingClient, Builder},
};
use simplicity_unchained_client::{
    Contract, Delay, Path,
    bitcoin::{
        self, Address, Amount, FeeRate, OutPoint, Sequence, Spend, Transaction,
        bdk_wallet::{
            KeychainKind, LocalOutput, TxOrdering, Wallet, chain::ChainPosition,
            coin_selection::LargestFirstCoinSelection,
        },
    },
    kernel::{MAX_OUTPUT_INDEX, simplicity::bitcoin::bip32::Xpriv},
};

pub fn client(esplora: &str) -> BlockingClient {
    Builder::new(esplora.trim_end_matches('/')).build_blocking()
}

/// Esplora's estimate for six blocks, in sat/vB. At least 1.
pub fn fee_rate(client: &BlockingClient) -> Result<f64> {
    // BDK's own function only accepts status 200, and mempool.space answers with 203.
    let response = client.get_request("/fee-estimates")?.send()?;
    let status = response.status_code;
    ensure!(
        (200..300).contains(&status),
        "The Esplora server has no fee estimates (HTTP {status}). Use --fee-rate"
    );
    let estimates: BTreeMap<String, f64> = serde_json::from_slice(response.as_bytes())?;
    Ok(estimates.get("6").map_or(1.0, |rate| rate.max(1.0)))
}

/// The contract's wallet and its confirmed coins.
pub struct Synced {
    wallet: Wallet,
    coins: Vec<LocalOutput>,
    tip: (u32, u64),
}

impl Synced {
    pub fn new(contract: &Contract, client: &BlockingClient, gap: u32) -> Result<Self> {
        let mut wallet = bitcoin::wallet(contract)?.create_wallet_no_persist()?;
        let found = client
            .full_scan(wallet.start_full_scan(), gap.max(1) as usize, 4)
            .context("Failed to search for coins")?;
        wallet.apply_update(found)?;
        let tip = client.get_block_info(&wallet.latest_checkpoint().hash())?;
        let mut coins: Vec<_> = wallet
            .list_unspent()
            .filter(|coin| coin.chain_position.is_confirmed())
            .collect();
        coins.sort_by_key(|coin| std::cmp::Reverse(coin.txout.value));
        Ok(Self {
            wallet,
            coins,
            tip: (tip.height, tip.mediantime),
        })
    }

    pub fn coins(&self) -> impl Iterator<Item = (OutPoint, Path, u64)> {
        self.coins.iter().map(|coin| {
            let path = Path {
                change: coin.keychain == KeychainKind::Internal,
                index: coin.derivation_index,
            };
            (coin.outpoint, path, coin.txout.value.to_sat())
        })
    }

    /// Whether the next block can spend the coin with this delay.
    fn is_older(&self, coin: &LocalOutput, delay: Delay) -> bool {
        let ChainPosition::Confirmed { anchor, .. } = coin.chain_position else {
            return false;
        };
        let (height, median_time) = self.tip;
        match delay {
            Delay::Blocks(blocks) => height + 1 >= anchor.block_id.height + u32::from(blocks),
            // The delay starts at the median time before the coin's block, which is always
            // earlier than the block's own time.
            Delay::Intervals(intervals) => {
                median_time >= anchor.confirmation_time + u64::from(intervals) * 512
            }
        }
    }

    /// Leaves out coins that a transaction with this delay can't spend yet, and returns how many.
    fn keep_older(&mut self, delay: Delay) -> usize {
        let (old, young): (Vec<_>, Vec<_>) = std::mem::take(&mut self.coins)
            .into_iter()
            .partition(|coin| self.is_older(coin, delay));
        self.coins = old;
        young.len()
    }

    pub fn pay(
        mut self,
        contract: &Contract,
        payments: &[(Address, u64)],
        change: Path,
        fee_rate: FeeRate,
        sequence: Option<u32>,
    ) -> Result<Spend> {
        ensure!(
            change.index < MAX_OUTPUT_INDEX,
            "{change} is too high for a change address"
        );
        if let Some(delay) = sequence.and_then(Delay::from_sequence) {
            self.keep_older(delay);
        }
        // BDK describes only the addresses that it knows, and the policy has to recognize the
        // change.
        let keychain = match change.change {
            true => KeychainKind::Internal,
            false => KeychainKind::External,
        };
        let _ = self.wallet.reveal_addresses_to(keychain, change.index);
        let usable: Vec<_> = self.coins.iter().map(|coin| coin.outpoint).collect();
        let unusable = self.wallet.list_unspent().map(|coin| coin.outpoint);
        let unusable = unusable.filter(|coin| !usable.contains(coin)).collect();
        let mut builder = self
            .wallet
            .build_tx()
            .coin_selection(LargestFirstCoinSelection);
        builder
            .set_condition(bitcoin::with_service(None))
            // Policies can refer to outputs by position, so keep the payments first and the change last.
            .ordering(TxOrdering::Untouched)
            .unspendable(unusable)
            .fee_rate(fee_rate)
            .drain_to(bitcoin::address(contract, change)?.script_pubkey());
        if let Some(sequence) = sequence {
            builder.set_exact_sequence(Sequence(sequence));
        }
        for (address, value) in payments {
            builder.add_recipient(address.script_pubkey(), Amount::from_sat(*value));
        }
        Ok(Spend::new(contract, builder.finish()?)?)
    }

    /// Moves up to `limit` coins with the recovery key.
    pub fn recover(
        mut self,
        contract: &Contract,
        to: &Address,
        key: &Xpriv,
        fee_rate: FeeRate,
        limit: usize,
    ) -> Result<Recovered> {
        let too_young = self.keep_older(contract.recovery_delay());
        if self.coins.is_empty() {
            bail!("No coin is older than the recovery delay; {too_young} are too young");
        }
        let count = self.coins.len();
        let input_fee = fee_rate.fee_vb(INPUT_SIZE).context("Invalid fee rate")?;
        self.coins.retain(|coin| coin.txout.value > input_fee);
        let dust = count - self.coins.len();
        ensure!(
            !self.coins.is_empty(),
            "No coin is worth its fee at this fee rate"
        );
        let left = self.coins.len().saturating_sub(limit);
        self.coins.truncate(limit);
        let outpoints: Vec<_> = self.coins.iter().map(|coin| coin.outpoint).collect();
        let mut builder = self.wallet.build_tx();
        builder
            .set_condition(bitcoin::with_recovery_key(contract))
            .add_utxos(&outpoints)?
            .manually_selected_only()
            .fee_rate(fee_rate)
            .drain_to(to.script_pubkey());
        let mut psbt = builder.finish()?;
        let fee = psbt.fee()?;
        psbt.sign(key, self.wallet.secp_ctx())
            .map_err(|(_, errors)| anyhow::anyhow!("Failed to sign: {errors:?}"))?;
        let transaction = bitcoin::finalize_recovery(&self.wallet, psbt)?;
        Ok(Recovered {
            transaction,
            fee: fee.to_sat(),
            left,
            dust,
            too_young,
        })
    }
}

/// BDK's estimate for one input of a contract, in vbytes. Coins below its fee would cost more
/// than they bring, and anyone can send them.
const INPUT_SIZE: u64 = 110;

pub struct Recovered {
    pub transaction: Transaction,
    pub fee: u64,
    pub left: usize,
    pub dust: usize,
    pub too_young: usize,
}

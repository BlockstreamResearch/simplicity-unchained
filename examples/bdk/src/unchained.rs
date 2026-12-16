//! What Simplicity Unchained adds to the BDK wallet: a contract, and one more signature.

use std::collections::BTreeMap;

use bdk_wallet::{
    Wallet,
    bitcoin::{Address, Amount, Transaction, bip32::Xpriv},
};
use simplicity_unchained_client::{
    AccountKey, Contract, ContractSpec, Cosigner, Delay, Network, Rules,
    bitcoin::{self, Spend},
};

use crate::{
    Result,
    wallet::{FEE_RATE, sign},
};

const NETWORK: Network = Network::Testnet4;
const ACCOUNT: &str = "87'/1'/0'";

/// At most this many satoshis may leave the contract per transaction, including the fee.
const LIMIT: u64 = 20_000;

/// Creates a contract for the wallet's seed, and checks that the service agrees on it.
pub fn create(
    seed: &[u8],
    recovery_seed: &[u8],
    service: &str,
    service_key: &str,
) -> Result<Contract> {
    let policy = Rules::new(NETWORK).limit(LIMIT).compile()?;
    let contract = Contract::from_spec(ContractSpec {
        profile: NETWORK.chain().profile().into(),
        network: NETWORK,
        program: policy.program_base64(),
        service_key: service_key.into(),
        user_key: AccountKey::from_seed(seed, NETWORK, ACCOUNT)?.expression(),
        recovery_key: AccountKey::from_seed(recovery_seed, NETWORK, ACCOUNT)?.expression(),
        recovery_delay: Delay::Blocks(144),
    })?;
    Cosigner::new(service)?.check(&contract)?;
    Ok(contract)
}

/// The contract as a BDK wallet. BDK finds its coins and gives out its addresses.
pub fn open(contract: &Contract) -> Result<Wallet> {
    Ok(bitcoin::wallet(contract)?.create_wallet_no_persist()?)
}

/// Like `wallet::pay`. The two differences are marked.
pub fn pay(
    wallet: &mut Wallet,
    key: &Xpriv,
    to: &Address,
    amount: Amount,
    contract: &Contract,
    service: &str,
) -> Result<Transaction> {
    let mut builder = wallet.build_tx();
    builder
        .add_recipient(to.script_pubkey(), amount)
        .fee_rate(FEE_RATE)
        // 1. Choose the script that the service signs too.
        .set_condition(bitcoin::with_service(None));
    let mut psbt = builder.finish()?;
    sign(wallet, key, &mut psbt)?;

    // 2. Run the policy, and let the service sign too. This replaces `finalize_psbt`.
    let spend = Spend::new(contract, psbt)?;
    let spend = Cosigner::new(service)?.cosign(contract, spend, &BTreeMap::new())?;
    Ok(spend.transaction()?)
}

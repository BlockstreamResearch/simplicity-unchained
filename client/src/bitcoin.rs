//! Bitcoin: a contract is a BDK wallet, and the service adds one more signature.
//!
//! BDK finds the coins, gives out addresses, builds the transactions and signs. This module
//! opens the contract in BDK and tells BDK which of the contract's scripts to use.

pub use bdk_wallet;
use bdk_wallet::{CreateParams, Wallet, descriptor::Condition};

pub use crate::kernel::{
    bitcoin::{ContractOutput, Leaf, Spend, address, output},
    simplicity::bitcoin::{
        Address, Amount, FeeRate, OutPoint, Psbt, ScriptBuf, Sequence, Transaction, TxOut, Txid,
    },
};
use crate::{Contract, Delay, Result, error::invalid};

/// The contract as a new BDK wallet. It holds no private keys.
///
/// BDK doesn't know the limits of co-signed transactions, such as [`crate::MAX_INPUTS`]. Build
/// with [`LargestFirstCoinSelection`], so that small coins, which anyone can send, don't use
/// them up.
///
/// [`LargestFirstCoinSelection`]: bdk_wallet::coin_selection::LargestFirstCoinSelection
pub fn wallet(contract: &Contract) -> Result<CreateParams> {
    let network = contract
        .network()
        .bitcoin()
        .ok_or_else(|| invalid("BDK only supports Bitcoin contracts"))?;
    Ok(Wallet::create_from_two_path_descriptor(contract.descriptor()).network(network))
}

/// For `TxBuilder::set_condition`: the user and the service sign. `wait` is the delay of
/// [`crate::Rules::wait`], if the policy has one.
pub fn with_service(wait: Option<Delay>) -> Condition {
    Condition {
        csv: wait.map(|delay| Sequence(delay.sequence())),
        timelock: None,
    }
}

/// For `TxBuilder::set_condition`: the recovery key signs alone. The network accepts the
/// transaction once every coin is older than the recovery delay.
pub fn with_recovery_key(contract: &Contract) -> Condition {
    with_service(Some(contract.recovery_delay()))
}

/// Finalizes a transaction that the recovery key signed.
///
/// Use this instead of BDK's `finalize_psbt`, which doesn't support delays in intervals and
/// panics if a coin is unconfirmed.
pub fn finalize_recovery(wallet: &Wallet, mut psbt: Psbt) -> Result<Transaction> {
    let outcome = wallet.try_finalize_psbt(&mut psbt).map_err(invalid)?;
    if !outcome.is_finalized() {
        return Err(invalid(
            "the recovery key's signature or the recovery delay is missing",
        ));
    }
    psbt.extract_tx().map_err(invalid)
}

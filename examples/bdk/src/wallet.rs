//! An ordinary BDK wallet. Nothing here knows about Simplicity Unchained.

use bdk_esplora::{EsploraExt as _, esplora_client::BlockingClient};
use bdk_wallet::{
    KeychainKind, SignOptions, Wallet,
    bitcoin::{Address, Amount, FeeRate, Network, Psbt, Transaction, bip32::Xpriv},
    template::Bip86,
};

use crate::Result;

pub const FEE_RATE: FeeRate = FeeRate::from_sat_per_vb_u32(1);

pub fn open(key: Xpriv) -> Result<Wallet> {
    let external = Bip86(key, KeychainKind::External);
    let internal = Bip86(key, KeychainKind::Internal);
    Ok(Wallet::create(external, internal)
        .network(Network::Testnet4)
        .create_wallet_no_persist()?)
}

pub fn sync(wallet: &mut Wallet, esplora: &BlockingClient) -> Result<()> {
    wallet.apply_update(esplora.full_scan(wallet.start_full_scan(), 5, 1)?)?;
    println!("Balance: {}", wallet.balance().total());
    Ok(())
}

pub fn sign(wallet: &Wallet, key: &Xpriv, psbt: &mut Psbt) -> Result<()> {
    psbt.sign(key, wallet.secp_ctx())
        .map_err(|(_, errors)| format!("can't sign: {errors:?}"))?;
    Ok(())
}

pub fn pay(wallet: &mut Wallet, key: &Xpriv, to: &Address, amount: Amount) -> Result<Transaction> {
    let mut builder = wallet.build_tx();
    builder
        .add_recipient(to.script_pubkey(), amount)
        .fee_rate(FEE_RATE);
    let mut psbt = builder.finish()?;
    sign(wallet, key, &mut psbt)?;
    if !wallet.finalize_psbt(&mut psbt, SignOptions::default())? {
        return Err("a signature is missing".into());
    }
    Ok(psbt.extract_tx()?)
}

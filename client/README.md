# Simplicity Unchained SDK

Adds Simplicity policies to a [BDK](https://bitcoindevkit.org/) wallet. BDK keeps doing the wallet's work: it finds coins, builds transactions and signs. The SDK creates the contract and gets the service's signature.

BDK doesn't support Liquid, so for Liquid contracts the SDK has [its own wallet functions](#liquid).

```toml
[dependencies]
bdk_wallet = "3.2.1"
simplicity-unchained-client = { git = "https://github.com/BlockstreamResearch/simplicity-unchained" }
```

## Start with a BDK wallet

This is plain BDK. It pays someone from an ordinary wallet:

```rust,no_run
use bdk_wallet::{SignOptions, Wallet, bitcoin::{Address, Amount, Transaction, bip32::Xpriv}};

# type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
fn pay(wallet: &mut Wallet, key: &Xpriv, to: &Address, amount: Amount) -> Result<Transaction> {
    let mut builder = wallet.build_tx();
    builder.add_recipient(to.script_pubkey(), amount);
    let mut psbt = builder.finish()?;
    psbt.sign(key, wallet.secp_ctx()).map_err(|(_, errors)| format!("{errors:?}"))?;

    wallet.finalize_psbt(&mut psbt, SignOptions::default())?;
    Ok(psbt.extract_tx()?)
}
```

The next sections put the same wallet under a policy. The [BDK example](https://github.com/BlockstreamResearch/simplicity-unchained/tree/master/examples/bdk) is a complete application with both versions.

## Create a contract

```rust,no_run
use simplicity_unchained_client::*;

# fn demo(seed: &[u8], recovery_seed: &[u8]) -> Result<()> {
let network = Network::Testnet4;

// At most 100,000 sats per transaction, including the fee.
let policy = Rules::new(network).limit(100_000).compile()?;

let contract = Contract::from_spec(ContractSpec {
    profile: network.chain().profile().into(),
    network,
    program: policy.program_base64(),
    // Get this key from the service's operator through a trusted channel.
    service_key: "<service key>".into(),
    // Or any `[fingerprint/path]xpub`, for example from a hardware wallet.
    user_key: AccountKey::from_seed(seed, network, "87'/1'/0'")?.expression(),
    recovery_key: AccountKey::from_seed(recovery_seed, network, "87'/1'/0'")?.expression(),
    recovery_delay: Delay::Blocks(4_320),
})?;

Cosigner::new("https://cosigner.example")?.check(&contract)?; // before funding
std::fs::write("contract.json", contract.to_json()).unwrap(); // back this up
# Ok(()) }
```

You need the contract file to spend and to recover. Nobody can spend with it alone, but it reveals the contract's addresses and, on Liquid, its amounts.

`Rules` builds common policies:

| Rule | Effect |
| --- | --- |
| `limit`, `limit_asset` | Most that can leave the contract per transaction, including the fee |
| `wait` | Age a coin needs before it can be spent. Without it, a thief with the user key could repeat transactions up to the limit |
| `pay_only` | Allowed recipients. On Liquid, pay their unconfidential address and leave some change |
| `max_fee` | Highest fee |
| `approvals` | Signatures from other people |

For anything else, write SimplicityHL and use `Policy::compile`. `Contract::from_spec` refuses a policy that is too expensive to run.

## Spend

Open the contract as a BDK wallet, then sync it and get its addresses like those of any other:

```rust,no_run
# use simplicity_unchained_client::*;
# fn demo(contract: Contract) -> std::result::Result<(), Box<dyn std::error::Error>> {
let mut wallet = bitcoin::wallet(&contract)?.create_wallet_no_persist()?;
# Ok(()) }
```

`pay` changes in two places:

```rust,no_run
use std::collections::BTreeMap;
use bdk_wallet::{Wallet, bitcoin::{Address, Amount, Transaction, bip32::Xpriv}};
use simplicity_unchained_client::{CheckedSpend, Contract, Cosigner, bitcoin::{self, Spend}};

# type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
fn pay(
    wallet: &mut Wallet, key: &Xpriv, to: &Address, amount: Amount,
    contract: &Contract, cosigner: &Cosigner,
) -> Result<Transaction> {
    let mut builder = wallet.build_tx();
    builder
        .add_recipient(to.script_pubkey(), amount)
        .set_condition(bitcoin::with_service(None)); // 1. choose the script
    let mut psbt = builder.finish()?;
    psbt.sign(key, wallet.secp_ctx()).map_err(|(_, errors)| format!("{errors:?}"))?;

    // 2. Instead of `finalize_psbt`: run the policy, and let the service sign too.
    let spend = Spend::new(contract, psbt)?;
    println!("{:#?}", spend.summary());
    let spend = cosigner.cosign(contract, spend, &BTreeMap::new())?;
    Ok(spend.transaction()?)
}
```

- If the policy uses `wait`, pass the same delay to `with_service`, and leave out younger coins with `exclude_below_confirmations`.
- BDK shuffles the outputs. If your policy refers to outputs by position, add `.ordering(TxOrdering::Untouched)`: the payments come first, in your order, and the change last. Policies from `Rules` don't need it.
- A transaction can spend at most 32 coins, and anyone can send small ones to an address. Build with BDK's `LargestFirstCoinSelection` so that they don't get in the way.

## Recover

The recovery key spends alone, without the service. Every coin must be older than the recovery delay:

```rust,no_run
use bdk_wallet::{Wallet, bitcoin::{Address, OutPoint, Transaction, bip32::Xpriv}};
use simplicity_unchained_client::{Contract, bitcoin};

# type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
fn recover(
    wallet: &mut Wallet, recovery_key: &Xpriv, to: &Address,
    contract: &Contract, old_coins: &[OutPoint],
) -> Result<Transaction> {
    let mut builder = wallet.build_tx();
    builder
        .add_utxos(old_coins)?
        .manually_selected_only()
        .drain_to(to.script_pubkey())
        .set_condition(bitcoin::with_recovery_key(contract));
    let mut psbt = builder.finish()?;
    psbt.sign(recovery_key, wallet.secp_ctx()).map_err(|(_, errors)| format!("{errors:?}"))?;
    Ok(bitcoin::finalize_recovery(wallet, psbt)?)
}
```

Use `finalize_recovery` and not BDK's `finalize_psbt`, which doesn't support delays in intervals and panics if a coin is unconfirmed. Keep a transaction to about 200 coins.

## Approvals

With `Rules::approvals`, other people have to approve each transaction:

1. Send them `ApprovalRequest::new(&contract, &spend, input, Digest::Transaction)` as JSON. It shows the transaction and its amounts.
2. They call `check` with their own copy of the contract file, read the summary and call `approve`.
3. Pass the results to `approvals_witness` and `Policy::witness`, and give that witness to `cosign` for every contract input.

## Custom jets

With the `plugins` feature, policies can use jets from the service's [plugin](https://github.com/BlockstreamResearch/simplicity-unchained/blob/master/core/README.md). Load the same plugin before anything else:

```rust,ignore
JetPlugin::load("libexample.so", None)?; // native code, so only load what you trust
```

`Policy`, `Contract` and `cosign` then know the jets. Approvers need the plugin too.

Without the plugin, `Contract::from_json` can't check the contract file and fails. `Contract::from_json_for_recovery` skips that check. Use its result only to recover coins: a forged file could show a strict policy next to the addresses of a different one.

## Liquid

`liquid::Esplora` finds the coins, `liquid::SpendBuilder` builds the transaction and `AccountKey` signs it:

```rust,no_run
use std::collections::BTreeMap;
use simplicity_unchained_client::{liquid::*, *};

# fn demo(contract: Contract, seed: &[u8], payee: Address, usdt: AssetId) -> Result<()> {
let esplora = Esplora::new("https://blockstream.info/liquidtestnet/api")?;
let pset = SpendBuilder::select(&contract, esplora.coins(&contract)?.coins)
    .pay(&payee, usdt, 25_000_000)
    .change(Path::change(0))
    .build()?;

let cosigner = Cosigner::new("https://cosigner.example")?;
let mut spend = cosigner.cosign(&contract, Spend::new(&contract, pset)?, &BTreeMap::new())?;
AccountKey::from_seed(seed, contract.network(), "87'/1'/0'")?.sign(&mut spend)?;
esplora.broadcast(&spend.finalize()?)?;
# Ok(()) }
```

- `SpendBuilder::select` spends only as many coins as it needs, and `SpendBuilder::new` spends all of them.
- The contract needs L-BTC for the fee.
- `coins` lists coins that their sender blinded for someone else under `unreadable`.
- If the policy uses `wait`, set `Esplora::min_age` to skip coins that are too young.
- To recover, pass coins older than the recovery delay to `SpendBuilder::new` and finish with `rest_to` and `recover`. Keep a transaction to about 200 coins and 10 assets.

LWK doesn't support these contracts. See the [upstream issues](https://github.com/BlockstreamResearch/simplicity-unchained/blob/master/doc/lwk-upstream-issues.md).

## Features

| Feature | Default | Provides |
| --- | --- | --- |
| `blocking` | yes | `Cosigner` and `liquid::Esplora` |
| `async` | no | `AsyncCosigner` |
| `rustls`, `native-tls` | `rustls` | TLS for both |
| `plugins` | no | `JetPlugin`, for [custom jets](#custom-jets) |

Without any features, the SDK does no I/O and builds for WebAssembly. Send `CosignRequest` with your own HTTP client.

## Security

- The policy protects against a stolen user key as long as the service is honest.
- Keep the recovery key away from the user key. You need it if the service stops signing.
- A thief with the user key can restart the recovery delay by paying coins back to the contract. If the key is stolen, ask the service's operator to stop signing.
- The service sees every transaction, and on Liquid the amounts. It never gets the user's signature, so it can't broadcast a transaction that it refused to sign.
- The SDK verifies everything the service returns. It doesn't check that coins are confirmed or unspent.
- The user key can be any key that signs BIP-340, including a MuSig2 or FROST key.

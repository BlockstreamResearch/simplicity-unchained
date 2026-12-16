# Simplicity Unchained SDK

Adds Simplicity policies to a Bitcoin or Liquid wallet. Your application keeps its keys and its wallet library. The SDK creates contracts, checks the service's answers and finalizes transactions.

```toml
[dependencies]
simplicity-unchained-client = { git = "https://github.com/BlockstreamResearch/simplicity-unchained" }
```

| Feature | Default | Provides |
| --- | --- | --- |
| `blocking` | yes | `Cosigner` and `Esplora` |
| `async` | no | `AsyncCosigner` |
| `rustls`, `native-tls` | `rustls` | TLS for both |
| `plugins` | no | `JetPlugin`, for [custom jets](#custom-jets) |

Without any features, the SDK does no I/O and builds for WebAssembly. Send `CosignRequest` with your own HTTP client.

## Create a contract

```rust,no_run
use simplicity_unchained_client::*;

# fn main() -> Result<()> {
let network = Network::Testnet4;

// At most 100,000 sats per transaction, and each coin rests for a day first.
let policy = Rules::new(network)
    .limit(100_000)
    .wait(Delay::Blocks(144))
    .compile()?;

let contract = Contract::from_spec(ContractSpec {
    profile: network.chain().profile().into(),
    network,
    program: policy.program_base64(),
    // Get this key from the service's operator through a trusted channel.
    service_key: "<service key>".into(),
    user_key: "[<fingerprint>/87h/1h/0h]<account xpub>".into(),
    recovery_key: "[<fingerprint>/87h/1h/0h]<another account xpub>".into(),
    recovery_delay: Delay::Blocks(4_320),
})?;

Cosigner::new("https://cosigner.example")?.check(&contract)?; // before funding
std::fs::write("contract.json", contract.to_json()).unwrap(); // back this up
println!("{}", contract.descriptor());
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

## Spend with BDK

Import `contract.descriptor()` into BDK, which then finds the coins, builds the PSBT and signs for the user. Ask the service for its signatures and finalize:

```rust,no_run
use std::collections::BTreeMap;
use simplicity_unchained_client::{bitcoin::Spend, *};

# fn demo(contract: Contract, signed_by_bdk: bitcoin::Psbt) -> Result<()> {
let spend = Spend::new(&contract, signed_by_bdk)?;
println!("{:#?}", spend.summary()); // checked locally; show it to the user

let cosigner = Cosigner::new("https://cosigner.example")?;
let spend = cosigner.cosign(&contract, spend, &BTreeMap::new())?;
let transaction = spend.transaction()?;
# Ok(()) }
```

[tests/bdk.rs](tests/bdk.rs) is a complete example. Build the PSBT for the descriptor's cooperative path, and set the sequence that `wait` needs. BDK can't finalize until the service has signed.

## Spend without a wallet library

`Esplora` finds the coins, `SpendBuilder` builds the transaction and `AccountKey` signs it. Both chains work the same way. On Liquid:

```rust,no_run
use std::collections::BTreeMap;
use simplicity_unchained_client::{liquid::*, *};

# fn demo(contract: Contract, seed: &[u8], payee: Address, usdt: AssetId) -> Result<()> {
let esplora = Esplora::new("https://blockstream.info/liquidtestnet/api")?;
let pset = SpendBuilder::select(&contract, esplora.liquid_coins(&contract)?.coins)
    .pay(&payee, usdt, 25_000_000)
    .change(Path::change(0))
    .build()?;

let cosigner = Cosigner::new("https://cosigner.example")?;
let mut spend = cosigner.cosign(&contract, Spend::new(&contract, pset)?, &BTreeMap::new())?;
AccountKey::from_seed(seed, contract.network(), "87'/1'/0'")?.sign(&mut spend)?;
esplora.broadcast(&spend.finalize()?)?;
# Ok(()) }
```

`SpendBuilder::select` spends only as many coins as it needs, and `SpendBuilder::new` spends all of them. Prefer `select`, because anyone can send small coins to an address and a transaction can spend at most 32.

On Liquid, the contract needs L-BTC for the fee. `liquid_coins` lists coins that their sender blinded for someone else under `unreadable`. If the policy uses `wait`, set `Esplora::min_age` to skip coins that are too young.

LWK doesn't support these contracts. See the [upstream issues](https://github.com/BlockstreamResearch/simplicity-unchained/blob/master/doc/lwk-upstream-issues.md).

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

## Recover

`SpendBuilder::recover` spends with the recovery key alone. Every coin must be older than the recovery delay. Keep a transaction to about 200 coins and, on Liquid, 10 assets:

```rust,no_run
use simplicity_unchained_client::{bitcoin::*, *};

# fn demo(contract: Contract, recovery: AccountKey, safe: Address) -> Result<()> {
let esplora = Esplora::new("https://mempool.space/testnet4/api")?;
let old = esplora.min_age(contract.recovery_delay()).bitcoin_coins(&contract)?;
let transaction = SpendBuilder::new(&contract, old.coins)
    .rest_to(&safe)
    .recover(&recovery)?;
# Ok(()) }
```

## Security

- The policy protects against a stolen user key as long as the service is honest.
- Keep the recovery key away from the user key. You need it if the service stops signing.
- A thief with the user key can restart the recovery delay by paying coins back to the contract. If the key is stolen, ask the service's operator to stop signing.
- The service sees every transaction, and on Liquid the amounts. It never gets the user's signature, so it can't broadcast a transaction that it refused to sign.
- The SDK verifies everything the service returns. It doesn't check that coins are confirmed or unspent.
- The user key can be any key that signs BIP-340, including a MuSig2 or FROST key.

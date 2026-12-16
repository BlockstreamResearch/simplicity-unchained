# BDK example

Starts with an ordinary [BDK](https://bitcoindevkit.org/) wallet on Testnet4, then moves its coins to a contract that can pay at most 20,000 sats per transaction, fee included. The [SDK's guide](../../client/README.md) explains each change.

| File | Contents |
| --- | --- |
| [`src/wallet.rs`](src/wallet.rs) | The BDK wallet: sync, sign, pay. It doesn't use the SDK. |
| [`src/unchained.rs`](src/unchained.rs) | What the SDK adds: create the contract, open it in BDK, pay with the service's signature |
| [`src/main.rs`](src/main.rs) | The commands below |

## Run

[Start a service](../../service/README.md#start) with `bitcoin_network = "testnet4"`. Then, in this directory, create the keys and the contract:

```bash
SERVICE_KEY=$(curl -s http://127.0.0.1:30431/simplicity-unchained/bitcoin/capabilities | jq -r .service_key)
cargo run -- init $SERVICE_KEY
```

Show the two addresses, and send Testnet4 coins to the first one:

```bash
cargo run -- address
```

After the payment confirms, pay the contract from the BDK wallet:

```bash
cargo run -- fund 50000
```

After that confirms too, pay back from the contract:

```bash
cargo run -- spend 10000
```

A payment above the limit fails with `Rejected`, before anything is sent to the service:

```bash
cargo run -- spend 30000
```

The keys are stored unencrypted in `wallet.json`, so use test coins only. To use other servers, set `SERVICE` and `ESPLORA`.

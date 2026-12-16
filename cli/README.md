# Command-line client

Creates contracts and spends from them, on Bitcoin and Liquid. Commands print JSON, and `--help` describes each one.

## Walkthrough

This uses Bitcoin Testnet4. You need a running [service](../service/README.md#start) and [`jq`](https://jqlang.org/).

```bash
cargo build --locked --release -p cli
alias unchained="$PWD/target/release/simplicity-unchained"
SERVICE=http://127.0.0.1:30431
ESPLORA=https://mempool.space/testnet4/api
```

### Create the contract

Create two secret seeds, and a policy that lets at most 50,000 sats leave per transaction:

```bash
unchained key-new user.seed
unchained key-new recovery.seed
unchained rules --network testnet4 --limit 50000 > policy.simf
```

`rules` can also add a waiting time, allowed addresses, a fee limit and approvals. `policy.simf` is SimplicityHL, so you can edit it or write your own.

Create the contract file. The recovery key can spend alone after 144 blocks:

```bash
unchained contract-new --network testnet4 --source policy.simf \
  --service-key "$(curl -fsS "$SERVICE/simplicity-unchained/bitcoin/capabilities" | jq -r .service_key)" \
  --user-key "$(unchained key-show user.seed --network testnet4 | jq -r .key)" \
  --recovery-key "$(unchained key-show recovery.seed --network testnet4 | jq -r .key)" \
  --recovery-blocks 144 --out contract.json
unchained check --contract contract.json --service "$SERVICE"
```

If someone else runs the service, ask them for its key instead of fetching it. Back up both seeds and `contract.json`, and store `recovery.seed` offline.

### Fund and spend

```bash
unchained address --contract contract.json | jq -r .address
```

Send Testnet4 coins there and wait for a confirmation. Then build a payment, review it, and have it co-signed:

```bash
unchained pay --contract contract.json --esplora "$ESPLORA" --to "<address>:10000" > payment.json
unchained review --contract contract.json --transaction payment.json
unchained cosign --contract contract.json --transaction payment.json \
  --service "$SERVICE" --seed user.seed > signed.json
unchained broadcast signed.json --esplora "$ESPLORA"
```

`pay` returns what is left to the contract. If you try to pay 60,000 sats, `cosign` fails with `policy rejected`.

If the policy makes coins wait, give `pay` the number of blocks with `--sequence`.

### Recover

Once the coins are 144 blocks old, the recovery key can move them without the service:

```bash
unchained recover --contract contract.json --esplora "$ESPLORA" \
  --recovery-seed recovery.seed --to "<address>" > recovered.json
unchained broadcast recovered.json --esplora "$ESPLORA"
```

Check the `fee` in `recovered.json` before you broadcast, because the fee rate comes from the Esplora server.

| Output | Meaning |
| --- | --- |
| `coins_left` | One transaction moves up to 200 coins. Run `recover` again for the rest |
| `too_young` | Coins that are still within the recovery delay |
| `dust` | Coins that cost more to spend than they're worth |
| `unlisted` | On Liquid, addresses with too many coins for the Esplora server. Try another server |

If coins are missing, search further with `--gap 1000`.

## Liquid

Use `--network liquidtestnet` and an Esplora server for Liquid Testnet. The contract needs some L-BTC for fees.

- Name the asset in payments: `--to "<address>:1000:<asset ID>"`.
- Limit other assets with `rules --limit "<amount>:<asset ID>"`. Once there is any limit, assets without one can't be spent.
- With `rules --pay-only`, give `pay` the recipient's unconfidential address.
- Set the recovery delay with `--recovery-intervals`, in units of 512 seconds. 5,063 are about 30 days.
- `coins` lists coins that their sender blinded for someone else under `unreadable`. Only the sender can help to spend them.

`recover` moves up to nine assets and L-BTC at a time. If there are more, it lists them and you choose with `--asset <asset ID>`. Start with the most valuable: every transaction needs L-BTC for its fee, and `recover` warns you before it spends the last of it.

## Approvals

A policy can require approval from other people. `--approver` takes an approver's x-only public key, and `--key-file` a file with their secret key, both in hex:

```bash
unchained rules --network testnet4 --approver "$ALICE" --approver "$BOB" --threshold 1 > policy.simf
# … create and fund the contract, build payment.json …
unchained approval-request --contract contract.json --transaction payment.json > request.json

# Alice, with her own copy of contract.json:
unchained approve --contract contract.json request.json                     # shows the transaction
unchained approve --contract contract.json request.json --key-file alice.key > alice.json

unchained cosign --contract contract.json --transaction payment.json --source policy.simf \
  --approver "$ALICE" --approver "$BOB" --approval alice.json \
  --service "$SERVICE" --seed user.seed > signed.json
```

List the approvers in the same order each time.

## Custom jets

If the policy uses jets from the service's [plugin](../core/README.md), give the same plugin to every command except `recover`:

```bash
unchained contract-new --jets libexample.so --source custom.simf …
unchained cosign --jets libexample.so --contract contract.json …
```

A plugin runs with your rights, so only use one that you trust.

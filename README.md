# Simplicity Unchained

Simplicity Unchained adds [Simplicity](https://simplicity-lang.org/) policies to Bitcoin and Liquid wallets. A co-signing service runs your policy off-chain and signs only the transactions it accepts, so the network itself doesn't need to support Simplicity.

## How it works

A contract is a Taproot wallet. Its coins can be spent in two ways:

- The user and the service sign together. The service signs only if the policy accepts the transaction.
- A recovery key signs alone, after a delay you choose. This works without the service.

The service derives a separate key for each contract from its policy, so nobody can swap the policy later.

| Profile | Networks | Jets |
| --- | --- | --- |
| `bitcoin-native` | Bitcoin, Testnet3, Testnet4, Signet, regtest | Bitcoin |
| `liquid-native` | Liquid, Liquid Testnet | Elements |

You write policies in [SimplicityHL](https://github.com/BlockstreamResearch/SimplicityHL). A service can also offer [custom jets](core/README.md) from a plugin.

Each contract has a standard output descriptor, so wallet software such as [BDK](https://bitcoindevkit.org/) can watch it and build its transactions.

## Get started

```bash
cargo build --locked --release -p service -p cli
```

[Start a service](service/README.md#start), then follow the [command-line walkthrough](cli/README.md). To use contracts in your own application, see the [Rust SDK](client/README.md).

## Repository

| Directory | Contents |
| --- | --- |
| [`service`](service/README.md) | Co-signing service |
| [`client`](client/README.md) | Rust SDK, for BDK wallets and Liquid |
| [`cli`](cli/README.md) | Command-line client |
| [`policy`](policy/README.md) | Contract derivation, transaction checks and policy evaluation, with their specification |
| [`core`](core/README.md) | Loader for custom jet plugins |
| [`jet_plugin_abi`](jet_plugin_abi/src/lib.rs) | Interface that plugins implement, published as `simplicity-unchained-jet-abi` |
| [`examples/bdk`](examples/bdk/README.md) | A BDK wallet with a contract added to it |

## Credits

Based on [Smart Contracts Unchained](https://zmnscpxj.github.io/bitcoin/unchained.html) by ZmnSCPxj.

Released under [CC0 1.0](LICENCE).

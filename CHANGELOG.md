# Changelog

## Crates 0.2.1 (unreleased)

- The SDK and its crates are on crates.io.
- `jet_plugin_abi` is now the package `simplicity-unchained-jet-abi`. Plugins keep importing it as `jet_plugin_abi`.

## 0.2.0 (2026-12-16)

Contracts, programs, requests and files from 0.1 don't work with 0.2.

### Removed

- The `bitcoin-policy-v1` and `liquid-policy-v1` profiles. Spend their coins with 0.1 before you upgrade, or use their recovery path. Their API paths answer `410 profile_removed`.
- The standalone runner in `core`, with its extended Bitcoin and Elements jet sets.

### Added

- The `bitcoin-native` and `liquid-native` profiles:
  - Policies use the standard Bitcoin or Elements jets and the SimplicityHL 0.10 compiler.
  - A contract is a wallet with many addresses and a standard descriptor.
  - A transaction can have 32 inputs and 32 outputs instead of 8, and include other wallets' inputs.
  - PSBTs and PSETs don't need parent transactions.
  - Liquid recovery needs only the contract file and the recovery key.
- A Rust SDK, `simplicity-unchained-client`.
- Custom jets: the service can load a plugin with `jet_plugin`.
- Signet and regtest.

### Changed

- One request signs every contract input.
- The service learns the recovery key and delay. Otherwise a thief with the user key could pass off their own address as change.
- `worker_timeout_ms` is 900 by default.
- The command-line client has new commands.
- Plugins must be rebuilt. Their base sets are now the standard Bitcoin and Elements jets, and the ABI version is 2.

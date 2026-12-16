# The native profiles

Specification of `bitcoin-native` and `liquid-native`, version 1. The service and the SDK both use this crate.

## Contract

A contract is defined by a network, a Simplicity program, the service's base key, the user's and recovery extended keys, and a recovery delay. `TaggedHash` is BIP-340's, integers are big-endian, and hashes are in the byte order that hashing produces.

```text
profile_hash = SHA256(manifest)
commitment   = TaggedHash("SimplicityUnchained/NativeContract/v1",
                 profile_hash || genesis_hash || cmr ||
                 user_chain_code || user_key || recovery_chain_code || recovery_key ||
                 recovery_delay as a 4-byte input sequence)
tweak        = TaggedHash("SimplicityUnchained/NativeServiceKey/v1", service_key || commitment)
chain_code   = TaggedHash("SimplicityUnchained/NativeChainCode/v1", commitment)
blinding_key = TaggedHash("SimplicityUnchained/NativeBlindingKey/v1", commitment)   (Liquid)
```

`service_key` is x-only. The user and recovery keys are compressed. `Chain::manifest` returns the manifest, a fixed string with the profile's version, jets and limits.

Two extended keys with depth 0 use this chain code and an even public key: the *service xpub*, which is `service_key + tweak·G`, and the *unspendable xpub*, which is the BIP-341 point without a known secret key. The contract's descriptor on Bitcoin is:

```text
tr(<unspendable>/<0;1>/*,{
  multi_a(2,<service>/<0;1>/*,<user>/<0;1>/*),
  and_v(v:pk(<recovery>/<0;1>/*),older(<delay>))
})
```

Liquid uses `ct(slip77(<blinding_key>),eltr(…))`. The blinding key comes from the contract, so recovery needs only the contract and the recovery key. Anyone who knows the contract or its commitment can read its amounts. To refer to a contract publicly, use `Contract::id`.

Addresses are `0/index` for receiving and `1/index` for change.

[tests/frozen.txt](tests/frozen.txt) holds test vectors. Funded addresses depend on them, so any change to these rules needs a new profile version.

## Transaction checks

Before the policy runs:

- The transaction has version 2, 1 to 32 inputs and 1 to 32 outputs.
- The PSBT or PSET names every spent output. Parent transactions aren't needed: `SIGHASH_DEFAULT` commits to the amount and script of every input, so false data gives an invalid signature.
- A contract input or output is recognized by deriving its address. Paths come from `tap_key_origins`, as wallets fill them in, and are never trusted. Address `0/0` needs no path.
- Outputs at index 100,000 or above don't count as the contract's. Otherwise someone with the user key could hide the coins at an address that no search finds.
- Contract inputs aren't finalized and use `SIGHASH_DEFAULT`. There is at least one.
- Any other Taproot input already has a valid key path signature, with `SIGHASH_DEFAULT` or `SIGHASH_ALL`. Contract coins can't be spent by key path, so this proves that nobody left out a contract coin to get around a limit.

On Liquid, also:

- Every input and output is explicit, or discloses its asset and amount with the PSET's blind proofs.
- Range proofs, surjection proofs and balances are valid.
- Every output to the contract is explicit, or unblinds with the contract's key to the disclosed asset and amount. Otherwise someone with the user key could make the coins unspendable for their owner.
- There is exactly one fee output, explicit and in L-BTC. No other output has an empty script, because it would burn coins. Peg-ins and issuances aren't supported.

## Evaluation

The policy runs once for each contract input. If it accepts all of them, the service signs each with the key at that address's path.

A run may cost at most 10,000,000 milliweight. The cost depends only on the program, so a contract with a more expensive policy can't be created. Programs with a `disconnect` node aren't supported.

The jets read the real transaction, with these differences:

- Every address of the contract appears as address `0/0`. A policy finds the contract's inputs and outputs by comparing scripts with `jet::current_script_hash()`.
- Input signatures are absent.
- The program appears as a leaf with version `0xbe`, beside the contract's own tree at address `0/0`, under the unspendable key at `0/0`.
- On Liquid, disclosed assets and amounts appear as explicit values without proofs. Such an output has the explicit nonce `TaggedHash("SimplicityUnchained/NativeOutput/v1", output || witness)`, over the consensus encodings of the real output and its proofs. An output without a nonce is explicit on-chain.

The program isn't pruned.

### Approvals

`jet::sig_all_hash()` covers one input and the contract. `jet::tx_hash()` covers the transaction and is the same for every input. On Liquid, both also cover the blinding of every output, through its nonce. Neither shows which of the contract's own addresses receives change. `jet::transaction_id()` can differ from the real transaction ID.

### Confidential recipients

Only the recipient can tell whether an output is blinded for them. The summary therefore shows addresses without a blinding key. A policy with a list of allowed recipients should also require that their outputs have no nonce. Otherwise a thief with the user key could send them coins they can't read or spend.

### Custom jets

If the service runs a [plugin](../core/README.md), its jets work next to the standard ones. They get the transaction described above in consensus encoding, and the cooperative script of address `0/0`. The contract commits to the CMRs of the jets it uses, but not to their implementation. Contracts that use only standard jets aren't affected.

### Running on-chain

A program with standard jets can also run on a network that supports Simplicity, at a different address. On Liquid, amounts must then be explicit on-chain.

## Using the crate

Decoding an untrusted program can exhaust the stack or never finish. Call `Contract::from_spec`, `Contract::from_json` and `CheckedSpend::evaluate` on one only in a process that you can stop. `Contract::with_cmr`, `Contract::from_json_for_recovery` and `Spend::from_bytes` don't decode the program.

The `plugins` feature adds `plugins::JetPlugin`, which loads a plugin for the whole process.

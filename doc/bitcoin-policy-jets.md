# Bitcoin policy jets

This page is for those who came after us. It covers:

- how a funding address commits to a policy program;
- what a jet set is, and how Simplicity Unchained uses jet sets;
- what each `bitcoin-policy-v1` jet does, except the Core jets.

## Glossary

### Programs

| Term | Meaning |
| --- | --- |
| Policy | A Simplicity program, usually written in SimplicityHL, that decides whether the service co-signs a transaction. The service runs it for every input it signs. A funding address commits to exactly one policy. |
| CMR | Commitment Merkle Root: a 32-byte hash that identifies a Simplicity program. It covers the program's structure, including the jets it uses. |
| Witness | Values that the spender gives the program at spend time, such as approval signatures. The program reads them as `witness::NAME`.|
| Approval | A signature over `policy_approval_hash` or `policy_transaction_approval_hash`, made by a key that the policy fixes. It arrives in the witness and approves one exact transaction. |

### Profiles

| Term | Meaning |
| --- | --- |
| Profile | A named, versioned set of rules for policies: `bitcoin-policy-v1` for Bitcoin and `liquid-policy-v1` for Liquid. It fixes the jet set, the checks on the transaction, the limits, and how the service key and approval digests are derived. Changing any of these needs a new profile version. |
| Registry | The list of jets that a profile defines, with their types, codes, costs and semantic contracts. The compiler, the CLI and the service use the same registry, so they agree on every jet. |
| Manifest | A JSON description of a profile: its registry, limits and rules. The service returns the `bitcoin-policy-v1` manifest from `GET /simplicity-unchained/policy/bitcoin/capabilities`. |
| Profile hash | The SHA-256 of the manifest, excluding its own `profile_hash` field. It identifies one exact profile version and is part of the signing commitment. Clients can pin it with `--profile-hash`. |

### Jets

| Term | Meaning |
| --- | --- |
| Jet | A built-in Simplicity function with a native implementation. SimplicityHL calls it as `jet::<name>`. |
| Jet set | A family of jets that share one bit encoding and one execution environment. A program is compiled and run against one jet set. See [Jet sets](#jet-sets). |
| Core jets | The 368 standard jets of `simplicity-lang`, for arithmetic, comparisons, bit operations, hashing and signature checks. |
| Bitcoin policy jets | The 55 jets, J01–J55, that `bitcoin-policy-v1` adds. They read the transaction being signed and the data that the address commits to. |

### Keys and addresses

| Term | Meaning |
| --- | --- |
| Service | The Simplicity Unchained co-signing server. It holds the base service private key, runs the policy for each input, and signs only if the policy succeeds. |
| Base service key | The service's own key pair. The service publishes the public key (`base_public_key_hex`) in its capabilities. Pin it before funding. |
| Signing commitment | A tagged hash of the profile hash, the network's genesis hash, the CMR and the script data hash. See [How a policy is committed](#how-a-policy-is-committed). |
| Service key | The base service public key, tweaked with the signing commitment. It appears in the cooperative leaf, and it differs for every profile, network, policy and script data. |
| User key | The user's x-only public key in the cooperative leaf. The user signs every cooperative spend with it. |
| Funding address | The P2TR address that commits to the policy. Coins sent to it can be spent only through the cooperative leaf or the recovery leaf. |
| Contract script | The scriptPubKey of the funding address. Every input of a co-signed transaction must spend an output with this script. |
| Cooperative leaf | The Taproot leaf `<service_key> OP_CHECKSIG <user_key> OP_CHECKSIGADD OP_2 OP_EQUAL`. A spend through it, a cooperative spend, needs signatures from both the service and the user. |
| Recovery leaf | A Taproot leaf that the user chooses and keeps private, for example the user's key with a CSV timelock. The service knows only its hash. It spends without the service and without the policy. |

## How a policy is committed

The funding address commits
to the policy through the service's public key, which is derived from the
policy.

The address is built in four steps.

1. **Compile the policy.** Use a compiler that knows the profile's jets (see
   [How Simplicity Unchained uses jet sets](#how-simplicity-unchained-uses-jet-sets)).
   The compiler outputs the program and its CMR (Commitment Merkle Root), a
   32-byte hash that identifies the program.

2. **Compute the signing commitment.**

   ```text
   commitment = TaggedHash("SimplicityUnchained/PolicySigningCommitment/v1",
                           profile_hash || genesis_hash || cmr || SHA256(script_data))
   ```

   `TaggedHash(tag, m)` is `SHA256(SHA256(tag) || SHA256(tag) || m)`, as in
   BIP-340. Each field is 32 bytes:

   - `profile_hash`: SHA-256 of the profile manifest. The manifest lists every
     jet in the jet set (name, types, code, CMR, cost and semantic contract)
     and the profile limits. Committing to it ties the address to these jet
     definitions.
   - `genesis_hash`: the genesis block hash of the service's network. The same
     policy gets a different address on each network.
   - `cmr`: the program's CMR. A different program gets a different address.
   - `SHA256(script_data)`: the hash of the script data. Script data is up to
     10,000 bytes of extra data committed with the program, empty by default.

3. **Tweak the service key.** Apply the BIP-341 TapTweak to the service's base
   public key, with the commitment in place of the Merkle root:

   ```text
   service_key = TapTweak(base_service_key, merkle_root = commitment)
   ```

4. **Build the Taproot output.** The internal key is the unspendable NUMS point
   from BIP-341, so the output can be spent only through its two script leaves:

   ```text
   P2TR output
   ├── Internal key: NUMS point 50929b74…ce803ac0 (no key-path spend)
   └── Script tree, both leaves at depth 1
       ├── Cooperative leaf: <service_key> OP_CHECKSIG <user_key> OP_CHECKSIGADD OP_2 OP_EQUAL
       └── Recovery leaf: chosen by the user and hidden; the service knows only its hash
   ```

   The cooperative leaf needs signatures from both the service and the user.
   The recovery leaf is a script of the user's choice, for example the user's
   key with a CSV timelock. It spends without the
   service and without the policy.

   This page calls the scriptPubKey of this output the **contract script**.
   Every coin at the funding address has it.

### What the service checks before it signs

For each input that it signs, the service:

1. Decodes the program with the `bitcoin-policy-v1` jet set and computes its
   CMR.
2. Rebuilds the commitment, `service_key` and the contract script from the
   CMR, the script data, the network, the user key and the recovery leaf hash.
3. Checks that every input of the transaction spends an output with that
   contract script. Each input must come with its full parent transaction.
4. Runs the program with the witness. The jets read the transaction from this
   verified context.
5. If the program succeeds, signs the input's BIP-341 `SIGHASH_DEFAULT` digest
   with the tweaked private key.

If a client sends a different program, the CMR differs, the rebuilt contract
script doesn't match the inputs, and the service refuses at step 3. This is
what binds the address to the policy.

## Jet sets

A jet is a Simplicity function with a native implementation, such as
`jet::add_32` or `jet::bip_0340_verify`. A jet set is a family of jets that
share one bit encoding and one execution environment. The environment is the
data that the jets read while the program runs, such as the transaction being
signed.

Each jet in a set has:

- a name, which SimplicityHL calls as `jet::<name>`;
- a source type (its arguments) and a target type (its result);
- a bit code, which identifies the jet in the encoded program;
- a CMR, which identifies the jet inside the program's CMR;
- a cost, which counts toward the program's execution limit.

A program is compiled, decoded and run against one jet set. This has two
consequences:

- The same bits can mean different jets in different sets, so a program must
  be decoded with the set it was compiled for.
- A jet's CMR is part of the program's CMR. Jets with the same name can have
  different CMRs in two sets, so the same source can compile to programs with
  different CMRs.

### How Simplicity Unchained uses jet sets

Each policy profile defines its own jet set:

| Profile | Jets | Defined in |
| --- | --- | --- |
| `bitcoin-policy-v1` | 368 Core jets and 55 Bitcoin policy jets | [`policy/src/jets.rs`](../policy/src/jets.rs), [`core/src/jets/policy.rs`](../core/src/jets/policy.rs) |
| `liquid-policy-v1` | 368 Core jets and 66 Liquid policy jets | [`policy/src/liquid/`](../policy/src/liquid/) |

A profile's jet set is used at every step:

- **Compile.** The SimplicityHL compiler learns the jet names and types from a
  jet hinter built on the profile's registry. For Bitcoin, this is
  `BitcoinPolicyHinter` in the `simplicity-lib` crate of the
  [web demo](https://github.com/BlockstreamResearch/simplicity-unchained-web-demo).
- **Commit.** The profile hash fingerprints the jet set and is part of the
  signing commitment.
- **Run.** The CLI and the service decode the program with the profile's jet
  set and run it against the verified context.

Native Rust hosts can also load extra jets from [plugins](../core/src/plugin/README.md).
The policy profiles don't use plugins.

## The `bitcoin-policy-v1` jet set

The set has few parts. A policy jet's code starts with `1`; the codes of all
other jets start with `0`:

| Part | Jets | Code | Origin |
| --- | --- | --- | --- |
| Core jets | 368 | `0` + Core code | `simplicity-lang` 0.9.0, unchanged |
| Bitcoin policy jets | 55 | `1` + 6-bit ID (0–54) | This profile |

Core jets cover arithmetic, comparisons, bit operations, hashing and signature
checks.

The Bitcoin policy jets read the transaction being signed and the data that
the address commits to. Their CMRs
aren't standard Simplicity jet CMRs. Each one is a tagged hash
(`SimplicityUnchained/PolicyJetIdentity/v1`) of the jet's full definition,
including its semantic contract. Changing a jet's definition changes its CMR.

To print the manifest, which lists every jet's types, code, CMR, cost and
semantic contract, run:

```sh
cargo run -p simplicity-unchained-policy --example manifest --locked
```

### Context checks

Before the program runs, the service builds a context from the PSBT. It
rejects the request if any of these checks fail:

- The transaction has version 2, 1–8 inputs and 1–8 outputs.
- Every input spends an output with the contract script and comes with its full
  parent transaction.
- All amounts and totals are valid Bitcoin amounts, and the outputs don't
  exceed the inputs.
- Each output script and the script data are at most 10,000 bytes.
- Signatures use `SIGHASH_DEFAULT`.

### Reading jet results

- **A missing entry is `None`.** Jets that take an index return `None` when the
  input, output or byte doesn't exist. They don't fail. Compare the index with
  `num_inputs()` or `num_outputs()` first, then `unwrap` the result, so an
  unexpected `None` fails the program.
- **`check_*` jets fail.** The `check_csv_*` and `check_cltv_*` jets return `()`
  and fail the program when their condition is false, like `assert!`.
- **Amounts are in satoshis**, as `u64`.
- **Hashes are in raw byte order.** Txids and block hashes come in the order
  that the hash function outputs them, which is the reverse of what block
  explorers show. For example, for Testnet4's genesis block:

  ```text
  Block explorer:          00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043
  network_genesis_hash():  43f08bdab050e35b567c864b91f47f50ae725ae2de53bcfbbaf284da00000000
  ```

## Jet reference

Each entry shows the jet's SimplicityHL signature, with descriptive parameter
names. Call a jet as `jet::<name>(...)`. The number in a heading is the jet's
number, A jet's ID is its number minus one. The example policies are in
[`examples/policy/`](../examples/policy/).

### Contract identity

These jets return values that the funding address commits to. They are the same
for every transaction that spends from the address.

#### `policy_profile_hash` (J01)

`policy_profile_hash() -> u256`

The profile hash of `bitcoin-policy-v1`.

**Useful for:** naming the profile version in a custom signed message.
`signing_commitment_hash` already includes it, together with the network, the
policy and the script data.

#### `policy_cmr` (J02)

`policy_cmr() -> u256`

The CMR of the running policy.

**Useful for:** naming the policy itself in a custom signed message. A policy
can't contain its own CMR as a constant, because the constant would change the
CMR.

#### `signing_commitment_hash` (J03)

`signing_commitment_hash() -> u256`

The signing commitment (see [How a policy is committed](#how-a-policy-is-committed)).

**Useful for:** one value that names the profile, the network, the policy and
the script data. [`constrained_source.simf`](../examples/policy/constrained_source.simf)
uses it to tag the messages that a source key signs.

#### `redeem_script_hash` (J04)

`redeem_script_hash() -> u256`

SHA-256 of the script data. For empty script data, it's the SHA-256 of zero
bytes. The name comes from the CLI's term for script data; it isn't the hash of
the recovery script.

**Useful for:** reading the script data in full. The spender passes the bytes
in the witness, and the policy checks their SHA-256 against this value.

#### `network_genesis_hash` (J05)

`network_genesis_hash() -> u256`

The genesis block hash of the service's network, in raw byte order.

**Useful for:** different behavior per network from one compiled policy, such
as lower limits on Testnet4.

### Transaction shape

#### `current_index` (J06)

`current_index() -> u32`

The index of the input that the service is signing. The service runs the
policy once per input, so the value differs between runs.

**Useful for:** building a custom digest that binds a signature to one input,
as `policy_approval_hash` does.

#### `version` (J07)

`version() -> u32`

The transaction version. It's always 2, because the context rejects other
versions, so a policy doesn't need to check it.

#### `tx_lock_time` (J08)

`tx_lock_time() -> u32`

The raw nLockTime field. Values below 500,000,000 are block heights; other
values are Unix times.

**Useful for:** locktime rules that `check_cltv_height` and `check_cltv_time`
don't cover, such as requiring no locktime (nLockTime = 0). Bitcoin enforces
nLockTime only when `has_effective_lock_time()` is true.

#### `num_inputs` (J09)

`num_inputs() -> u32`

The number of inputs, from 1 to 8.

**Useful for:** checking every input. Policies repeat a check for slots 0 to 7
and use this count to skip the slots that don't exist, as in
[`constrained_source.simf`](../examples/policy/constrained_source.simf). It
also lets a policy require an exact number of inputs.

#### `num_outputs` (J10)

`num_outputs() -> u32`

The number of outputs, from 1 to 8.

**Useful for:** checking every output the same way, as in
[`recipient_allowlist.simf`](../examples/policy/recipient_allowlist.simf), or
requiring an exact number of outputs.

### Inputs

Every input spends a coin with the contract script, so the three script jets
in this group return the same data for every input.

#### `input_prev_outpoint` (J11)

`input_prev_outpoint(index: u32) -> Option<(u256, u32)>`

The outpoint that input `index` spends: the txid of its parent transaction, in
raw byte order, and the output index (vout).

**Useful for:** restricting which coins can be spent.
[`constrained_source.simf`](../examples/policy/constrained_source.simf)
accepts only coins whose outpoint a fixed source key has signed. When a policy
hashes the vout with the Core SHA-256 jets, its 4 bytes are big-endian, unlike
in the transaction.

#### `input_value` (J12)

`input_value(index: u32) -> Option<u64>`

The value of the coin that input `index` spends, read from its parent
transaction.

**Useful for:** rules that pair inputs with outputs, for example that output
`i` carries the value of input `i`, minus at most a fixed fee share.

#### `input_script_hash` (J13)

`input_script_hash(index: u32) -> Option<u256>`

SHA-256 of the scriptPubKey of the coin that input `index` spends. For every
existing input, it equals `current_script_hash()`.

#### `input_script_size` (J14)

`input_script_size(index: u32) -> Option<u32>`

The length in bytes of the scriptPubKey of the coin that input `index` spends.
For every existing input, it's 34, the size of a P2TR scriptPubKey.

#### `input_script_byte` (J15)

`input_script_byte(index: u32, offset: u32) -> Option<u8>`

The byte at `offset` in the scriptPubKey of the coin that input `index` spends.
It reads raw bytes and doesn't parse opcodes. For every existing input, it reads
the contract script: `0x51`, `0x20`, then the 32-byte Taproot output key.

#### `input_sequence` (J16)

`input_sequence(index: u32) -> Option<u32>`

The raw nSequence of input `index`, including all flag bits.

**Useful for:** sequence rules that the decoding jets don't cover, such as
requiring every input to be final (`0xffffffff`). For relative timelocks, use
`input_lock_blocks` or `input_lock_intervals`, which decode this field.

### Current input

These jets read the input that the service is signing, at `current_index()`.
They return the same values as the matching `input_*` jets, without `Option`,
because the current input always exists.

#### `current_prev_outpoint` (J17)

`current_prev_outpoint() -> (u256, u32)`

The outpoint that the current input spends.

**Useful for:** per-coin authorizations: a key signs the outpoint of a coin,
and the policy checks that signature when the coin is spent.

#### `current_value` (J18)

`current_value() -> u64`

The value of the coin being signed.

**Useful for:** rules that depend on the coin's size, such as asking for an
approval only for coins above a threshold. To limit how much leaves the
contract, use `current_script_debit` instead.

#### `current_script_hash` (J19)

`current_script_hash() -> u256`

SHA-256 of the contract script.

**Useful for:** recognizing change. An output whose `output_script_hash` equals
this value pays back to the contract, as in
[`recipient_allowlist.simf`](../examples/policy/recipient_allowlist.simf).

#### `current_sequence` (J20)

`current_sequence() -> u32`

The raw nSequence of the current input.

**Useful for:** requiring the current input to be final (`0xffffffff`), which
turns off its relative timelock and its RBF signal.

### Outputs

#### `output_value` (J21)

`output_value(index: u32) -> Option<u64>`

The value of output `index`.

**Useful for:** limits on specific outputs, such as "output 0 pays at least
50,000 sats".

#### `output_script_hash` (J22)

`output_script_hash(index: u32) -> Option<u256>`

SHA-256 of the scriptPubKey of output `index`.

**Useful for:** recipient allowlists. Compare it with the SHA-256 of each
approved scriptPubKey, as in
[`recipient_allowlist.simf`](../examples/policy/recipient_allowlist.simf).
Hash the raw scriptPubKey bytes, not the address text.

#### `output_script_size` (J23)

`output_script_size(index: u32) -> Option<u32>`

The length in bytes of the scriptPubKey of output `index`.

**Useful for:** shape checks, together with `output_script_byte`. For example,
a P2TR scriptPubKey is 34 bytes long.

#### `output_script_byte` (J24)

`output_script_byte(index: u32, offset: u32) -> Option<u8>`

The byte at `offset` in the scriptPubKey of output `index`. It reads raw bytes,
including pushed data, and doesn't parse opcodes.

**Useful for:** checking or reading part of a script, such as the `0x51 0x20`
prefix of a P2TR output, as in
[`constrained_source.simf`](../examples/policy/constrained_source.simf), or
the payload of an `OP_RETURN` output.

#### `output_script_class` (J25)

`output_script_class(index: u32) -> Option<u8>`

The type of output `index`, found by its exact byte pattern:

| Class | Type | Pattern |
| --- | --- | --- |
| 0 | Other | Anything else, including unknown witness versions |
| 1 | P2PKH | `76 a9 14 <20 bytes> 88 ac` |
| 2 | P2SH | `a9 14 <20 bytes> 87` |
| 3 | P2WPKH | `00 14 <20 bytes>` |
| 4 | P2WSH | `00 20 <32 bytes>` |
| 5 | P2TR | `51 20 <32 bytes>` |
| 6 | OP_RETURN | Starts with `6a` |

**Useful for:** allowing or forbidding output types, such as P2TR only, or no
`OP_RETURN` outputs. A class doesn't prove that the output can be spent, or by
whom.

### Amounts

These jets look at the whole transaction, so they return the same value for
every input. For example, take this transaction, which spends two contract
coins:

| Input or output | Value (sats) |
| --- | --- |
| Input 0: contract coin | 60,000 |
| Input 1: contract coin | 40,000 |
| Output 0: payment to another script | 20,000 |
| Output 1: change to the contract script | 70,000 |
| Output 2: `OP_RETURN` | 0 |

The amount jets return:

| Jet call | Result |
| --- | --- |
| `total_input_value()` | 100,000 |
| `total_output_value()` | 90,000 |
| `tx_fee()` | 10,000 |
| `value_returned_to_current_script()` | 70,000 |
| `current_script_debit()` | 30,000: the 20,000 payment plus the 10,000 fee |
| `input_value_for_script(current_script_hash())` | 100,000 |
| `output_value_for_script(current_script_hash())` | 70,000 |
| `output_count_for_script(current_script_hash())` | 1 |

This transaction is the test fixture in
[`policy/tests/kernel.rs`](../policy/tests/kernel.rs).

#### `total_input_value` (J26)

`total_input_value() -> u64`

The sum of all input values. Every input is a contract coin, so this is
everything that the transaction takes from the contract, before change.

**Useful for:** relative limits, such as a fee of at most 1% of the spent
value.

#### `total_output_value` (J27)

`total_output_value() -> u64`

The sum of all output values, including change.

**Useful for:** relative limits on outputs, such as a minimum share for one
output.

#### `tx_fee` (J28)

`tx_fee() -> u64`

`total_input_value() - total_output_value()`. It's never negative: the context
rejects transactions whose outputs exceed their inputs.

**Useful for:** capping the fee. Without a cap, a transaction that pays only
allowed recipients can still give most of the coins to miners. See
[`capped_debit.simf`](../examples/policy/capped_debit.simf). For a fee-rate
cap, see `tx_vsize_lower_bound`.

#### `input_value_for_script` (J29)

`input_value_for_script(script_hash: u256) -> u64`

The total value of the inputs whose coins have a scriptPubKey with this
SHA-256, or zero if none match. Every input spends the contract script, so it
returns
`total_input_value()` for `current_script_hash()` and zero for any other hash.

#### `output_value_for_script` (J30)

`output_value_for_script(script_hash: u256) -> u64`

The total value of the outputs whose scriptPubKey has this SHA-256, or zero if
none match.

**Useful for:** totals per recipient. It counts every output to that script,
so splitting a payment into several outputs doesn't get around a limit or a
minimum.

#### `output_count_for_script` (J31)

`output_count_for_script(script_hash: u256) -> u32`

The number of outputs whose scriptPubKey has this SHA-256.

**Useful for:** rules on how many outputs go to one script, such as at most one
change output, or exactly one payment to a merchant.

#### `value_returned_to_current_script` (J32)

`value_returned_to_current_script() -> u64`

The total value of the outputs whose scriptPubKey is exactly the contract
script. It compares bytes and ignores any change labels in the PSBT.

**Useful for:** rules on what stays in the contract, such as a minimum amount
of change.

#### `current_script_debit` (J33)

`current_script_debit() -> u64`

The value that leaves the contract, including the fee:
`total_input_value() - value_returned_to_current_script()`.

**Useful for:** a spending cap per transaction, as in
[`capped_debit.simf`](../examples/policy/capped_debit.simf). Splitting a
payment into several outputs doesn't get around it. It isn't a daily limit:
each transaction is checked on its own.

### Replaceability and timelocks

These jets read what the transaction declares, not the current height or time.
Bitcoin enforces declared timelocks, so once a `check_*` jet passes, the
transaction can't be mined before its lock expires.

#### `is_rbf_signaled` (J34)

`is_rbf_signaled() -> bool`

`true` if any input's nSequence is below `0xfffffffe`, which signals
replaceability under BIP-125. It doesn't tell whether nodes will accept a
replacement.

**Useful for:** requiring or forbidding the signal. For example, a policy can
require it so that a stuck transaction can be replaced with one that pays a
higher fee. The replacement needs new signatures, so the policy runs again.

#### `has_effective_lock_time` (J35)

`has_effective_lock_time() -> bool`

`true` if nLockTime isn't zero and at least one input's nSequence isn't
`0xffffffff`. Bitcoin enforces nLockTime only in this case.

**Useful for:** checking that `tx_lock_time()` is enforced before a policy
relies on it.

#### `input_lock_blocks` (J36)

`input_lock_blocks(index: u32) -> Option<u16>`

The block-based relative timelock (BIP-68) of input `index`: the low 16 bits of
its nSequence. `None` if the input doesn't exist, if its relative timelock is
disabled (bit 31 set) or if the timelock is time-based (bit 22 set).

**Useful for:** delays on every input.
[`constrained_source.simf`](../examples/policy/constrained_source.simf)
requires each spent coin to be at least 16 blocks old when the transaction is
mined.

#### `input_lock_intervals` (J37)

`input_lock_intervals(index: u32) -> Option<u16>`

The time-based relative timelock of input `index`, in units of 512 seconds.
`None` if the input doesn't exist, if its relative timelock is disabled or if
the timelock is block-based.

**Useful for:** delays on every input, measured in time instead of blocks.

#### `current_lock_blocks` (J38)

`current_lock_blocks() -> Option<u16>`

`input_lock_blocks` for the current input.

**Useful for:** rules that depend on the delay, such as allowing a larger debit
when the delay is longer. For a simple minimum, use `check_csv_blocks`.

#### `current_lock_intervals` (J39)

`current_lock_intervals() -> Option<u16>`

`input_lock_intervals` for the current input.

**Useful for:** the same rules in time units. For a simple minimum, use
`check_csv_intervals`.

#### `check_csv_blocks` (J40)

`check_csv_blocks(min_blocks: u16)`

Fails unless the current input has an enabled block-based relative timelock of
at least `min_blocks`. A disabled or time-based timelock fails, even when
`min_blocks` is 0. It works like `OP_CHECKSEQUENCEVERIFY`.

**Useful for:** a minimum delay: the transaction can't be mined until the coin
being signed is `min_blocks` blocks old.

#### `check_csv_intervals` (J41)

`check_csv_intervals(min_intervals: u16)`

The same check for a time-based relative timelock, in units of 512 seconds. A
disabled or block-based timelock fails.

**Useful for:** a minimum delay measured in time.

#### `check_cltv_height` (J42)

`check_cltv_height(min_height: u32)`

Fails unless all of these hold:

- `min_height` is a block height (below 500,000,000);
- nLockTime is a block height and at least `min_height`;
- the current input's nSequence isn't `0xffffffff`, so Bitcoin enforces
  nLockTime.

It works like `OP_CHECKLOCKTIMEVERIFY`.

**Useful for:** "not before block N" rules, as in
[`constrained_source.simf`](../examples/policy/constrained_source.simf).

#### `check_cltv_time` (J43)

`check_cltv_time(min_time: u32)`

The same check for Unix times: `min_time` and nLockTime must both be at least
500,000,000.

**Useful for:** "not before time T" rules. Bitcoin compares time locks with
the median time of the last 11 blocks (BIP-113), which is usually about an hour
behind real time.

### Transaction hashes

These jets hash parts of the transaction, serialized as in Bitcoin, with a
single SHA-256. Each list starts with its item count (a CompactSize), so the
values differ from the BIP-341 sighash components. Use them to bind your own
signed messages to parts of the transaction.

#### `unsigned_tx_hash` (J44)

`unsigned_tx_hash() -> u256`

SHA-256 of the transaction without witness data: version, inputs, outputs and
nLockTime. Hashing this value once more with SHA-256 gives the txid, in raw
byte order.

**Useful for:** binding a message to the whole transaction, or computing its
txid.

#### `prevouts_hash` (J45)

`prevouts_hash() -> u256`

SHA-256 of the coins that the inputs spend, in input order: each coin's value
and scriptPubKey.

**Useful for:** binding a message to the amounts being spent.

#### `tx_inputs_hash` (J46)

`tx_inputs_hash() -> u256`

SHA-256 of the input list: each input's outpoint, an empty scriptSig and its
nSequence.

**Useful for:** binding a message to the coins being spent, without the
outputs.

#### `tx_outputs_hash` (J47)

`tx_outputs_hash() -> u256`

SHA-256 of the output list: each output's value and scriptPubKey.

**Useful for:** fixed payouts. A policy can require the outputs to match a list
computed in advance, whichever contract coins fund them. The list can't include
change to the contract script, because the contract script depends on the
policy. Pair it with a fee cap, because the inputs aren't fixed.

### Keys, leaves and sighash

#### `cooperative_leaf_hash` (J48)

`cooperative_leaf_hash() -> u256`

The BIP-341 leaf hash of the cooperative leaf (leaf version `0xc0`).

**Useful for:** binding a message to the service key and the user key at once.

#### `cooperative_sighash_default` (J49)

`cooperative_sighash_default() -> u256`

The BIP-341 `SIGHASH_DEFAULT` digest of the current input for the cooperative
leaf. If the policy succeeds, the service signs exactly this digest, and so does
the user.

**Useful for:** requiring a third signature over exactly what the service and
the user sign. For approvals, prefer `policy_approval_hash`, which the CLI
computes for you.

#### `cooperative_user_pubkey` (J50)

`cooperative_user_pubkey() -> Pubkey`

The user key in the cooperative leaf.

**Useful for:** using the user's key inside the policy, for example as one key
of an approval threshold, without writing it into the program. One compiled
policy can then serve many users.

#### `cooperative_service_pubkey` (J51)

`cooperative_service_pubkey() -> Pubkey`

The service key in the cooperative leaf: the base service key tweaked with the
signing commitment.

**Useful for:** binding a message to the service key alone.

#### `recovery_leaf_hash` (J52)

`recovery_leaf_hash() -> u256`

The Taproot hash of the hidden recovery part of the tree, usually one leaf. The
service checks it by rebuilding the funding address, so it's always the
contract's real value. It doesn't reveal the recovery script.

**Useful for:** pinning the recovery path. A policy can refuse to co-sign
unless the contract uses a known recovery leaf, for example one controlled by a
company key.

### Approvals

An approval is a signature over one of these digests, by a key that the policy
fixes. Sign the 32 bytes directly with BIP-340, without hashing them again.
`policy approval-hash` computes both digests locally. Any change to the
transaction needs new approvals.

#### `policy_approval_hash` (J53)

`policy_approval_hash() -> u256`

```text
TaggedHash("SimplicityUnchained/PolicyInputApproval/v1",
           policy_transaction_approval_hash || input_index || cooperative_sighash_default)
```

`input_index` is 4 bytes, big-endian. The digest differs for each input.

**Useful for:** approving one input of one transaction. Each input needs its
own approvals, as in
[`approvals_2_of_3_per_input.simf`](../examples/policy/approvals_2_of_3_per_input.simf).

#### `policy_transaction_approval_hash` (J54)

`policy_transaction_approval_hash() -> u256`

```text
TaggedHash("SimplicityUnchained/PolicyTransactionApproval/v1",
           profile_hash || genesis_hash || signing_commitment || unsigned_tx_hash ||
           prevouts_hash || cooperative_leaf_hash || recovery_leaf_hash)
```

The digest is the same for every input of the transaction.

**Useful for:** approving a whole transaction: one signature from each approver
covers all of its inputs, as in
[`approvals_2_of_3.simf`](../examples/policy/approvals_2_of_3.simf).

### Transaction size

#### `tx_vsize_lower_bound` (J55)

`tx_vsize_lower_bound() -> u32`

The size in bytes of the transaction without witness data. The final virtual
size is never smaller, because witness data only adds to it.

**Useful for:** a fee-rate cap. If
`tx_fee() <= max_rate * tx_vsize_lower_bound()`, the real fee rate is at most
`max_rate` sat/vB. The check is stricter than the real rate, because the bound
leaves out the signatures, script and control block in the witness.

### Legacy Unchained jets

These three jets come from the earlier `CoreExtension` jet set.

#### `get_opcode_from_script`

`get_opcode_from_script(offset: u8) -> u8`

The byte at `offset` in the script data. Fails if `offset` is past the end.
Despite its name, it returns raw bytes and doesn't parse opcodes. It costs 100
milliweight.

**Useful for:** reading parameters from the script data, so one compiled policy
can serve contracts with different parameters. Only the first 256 bytes are
reachable, because the offset is a `u8`.

#### `get_pubkey_from_script`

`get_pubkey_from_script(offset: u8) -> Pubkey`

Reads 34 bytes of the script data at `offset`: `0x21`, then `0x02` or `0x03`,
then 32 bytes. Returns the 32 bytes, which are the x coordinate of a compressed
public key. Fails if the bytes don't match this pattern or run past the end. It
doesn't check that the key is valid. It costs 100 milliweight.

**Useful for:** keeping keys out of the program. With the keys in the script
data, one compiled policy can serve many key sets.

#### `tx_approval_hash`

`tx_approval_hash() -> u256`

The approval digest of the earlier jet set:

```text
TaggedHash("SimplicityUnchained/BitcoinApproval/v1",
           network_id || input_index || legacy_commitment || unsigned_tx_hash || prevouts_hash)

legacy_commitment = TaggedHash("SimplicityUnchained/SigningCommitment/v1",
                               cmr || SHA256(script_data))
```

`network_id` is one byte: 0 for Bitcoin, 1 for Testnet and 2 for Testnet4.
`input_index` is 4 bytes, big-endian. It costs 356 milliweight.

**Note:** kept for compatibility. `policy approval-hash` doesn't report this
digest, so new policies should use `policy_approval_hash` or
`policy_transaction_approval_hash`.

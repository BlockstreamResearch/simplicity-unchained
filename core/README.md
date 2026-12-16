# Custom jets

A plugin is a native library that adds jets to Simplicity policies. The service's operator chooses one plugin, and clients load the same one to compile and check policies that use it.

> ⚠️ A plugin runs with all the rights of the process that loads it. Only load one that you built or reviewed.

To use a plugin, see the instructions for the [service](../service/README.md#custom-jets), the [SDK](../client/README.md#custom-jets) and the [command line](../cli/README.md#custom-jets).

## Writing a plugin

Create a library crate:

```toml
[lib]
crate-type = ["cdylib"]

[dependencies]
jet_plugin_abi = { git = "https://github.com/BlockstreamResearch/simplicity-unchained" }
```

```rust,ignore
use jet_plugin_abi::{CFrameItem, JetEnv, read_bits, write_bits};

/// `fn divide(a: u64, b: u64) -> u64`: fails if `b` is zero.
unsafe extern "C" fn divide(dst: *mut CFrameItem, mut src: CFrameItem, _: *const JetEnv) -> bool {
    let [a, b] = [0; 2].map(|_: u64| unsafe { read_bits(&mut src, 64) });
    let Some(quotient) = a.checked_div(b) else {
        return false; // the policy rejects the transaction
    };
    unsafe { write_bits(&mut *dst, quotient, 64) };
    true
}

jet_plugin_abi::register_jets! {
    base: Bitcoin, // or Elements for Liquid
    jets: {
        divide: "*ll" -> "l" {
            cost_milliweight: 200,
            code: 0b1111_1111_10,
            code_len: 10,
            cmr: [/* 32 random bytes */],
        },
    },
}
```

SimplicityHL programs call it as `jet::divide(a, b)`. A plugin can have up to 32 jets.

| Field | Description |
| --- | --- |
| Name | Lowercase letters, digits and `_`, not starting with a digit |
| Types | Prefix notation: `1` unit, `2` bool, `c` u8, `s` u16, `i` u32, `l` u64, `h` u256, `*AB` pair, `+AB` choice. A pair as the input becomes two arguments, and `+1A` becomes `Option<A>` |
| `cost_milliweight` | Counts toward the limit of 10,000,000 per evaluation |
| `code`, `code_len` | The jet's bit encoding. No jet's code may be the start of another's, including the standard jets |
| `cmr` | Identifies the jet. Contracts commit to it |

A jet must read and write exactly as many bits as its types have. Nothing checks this, and a mistake corrupts memory. It must also be deterministic, because the client and the service compare their results.

`JetEnv` gives a jet the script being spent, the serialized transaction and the input's index, [as the policy sees them](../policy/README.md#evaluation). The transaction doesn't include the amounts being spent. Pass those as arguments, for example from `jet::input_value`.

[plugin_tests/native_jets](../plugin_tests/native_jets/jets.rs) has complete plugins for both chains.

## Changing a plugin

Contracts depend on the jets they use, not on the plugin as a whole.

- You can add jets at any time.
- Don't remove a jet or change its `code` while contracts that use it hold coins. The service couldn't read their policies any more, which leaves only recovery.
- Never change a jet's types, cost or behavior. Add a new jet with another name, `code` and `cmr`. Nothing else protects existing contracts from such a change.

Recovery doesn't need the plugin.

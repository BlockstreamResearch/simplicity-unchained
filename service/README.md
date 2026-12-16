# Co-signing service

Runs the policies of `bitcoin-native` and `liquid-native` contracts and signs the transactions they accept. It keeps no database: everything it needs comes from its key and the request.

## Start

Create a configuration with a new key:

```bash
umask 077
cat > config.toml <<EOF
[service]
port = 30431
private_key = "$(openssl rand -hex 32)"
bitcoin_network = "testnet4"
liquid_network = "liquidtestnet"
EOF
```

Back up this file. If you lose the key, existing contracts can only be spent with their recovery keys.

```bash
cargo run --release -p service -- start --config config.toml
```

| Setting | Default | Description |
| --- | --- | --- |
| `port` | | Listens on all interfaces |
| `private_key` | | 32 bytes in hex |
| `bitcoin_network` | | `bitcoin`, `testnet`, `testnet4`, `signet` or `regtest` |
| `liquid_network` | `liquidtestnet` | `liquid` or `liquidtestnet` |
| `worker_slots` | number of CPUs, at least 2 | Requests evaluated at the same time |
| `worker_timeout_ms` | 900 | Time limit per evaluation, up to 5000. Raise it if valid requests fail with `504` |
| `jet_plugin` | none | Path of a [custom jet](#custom-jets) plugin |

Put the service behind a reverse proxy with TLS and per-client rate limits. [nginx.example.conf](nginx.example.conf) is a starting point. The service sends no CORS headers, so a web app needs a proxy on its own origin.

### Docker

From the repository root:

```bash
docker build -t simplicity-unchained-service .
docker run --rm -p 127.0.0.1:30431:30431 \
  --mount type=bind,src="$PWD/config.toml",dst=/app/config.toml,readonly \
  simplicity-unchained-service
```

The container runs as UID 1000, which must be able to read `config.toml`.

### Custom jets

The service can load one [plugin](../core/README.md) with extra jets for Bitcoin or Liquid policies:

```toml
jet_plugin = "/app/plugins/libexample.so"
```

Build the plugin for the platform the service runs on. The Docker image is based on Debian 12.

> ⚠️ A plugin is native code that takes part in deciding what gets signed, and it can read every file the service can read, including `config.toml`. Only use one that you built or reviewed.

The service loads the plugin at startup and logs its jets and file hash. If you replace the file, restart the service; until then, requests for that chain fail. Keep old jets available while contracts that use them hold coins. See [Changing a plugin](../core/README.md#changing-a-plugin).

## API

Paths start with `/simplicity-unchained`. `{chain}` is `bitcoin` or `liquid`. The [SDK](../client/README.md) makes these requests and checks the replies.

| Request | Result |
| --- | --- |
| `GET /version` | Version of the service |
| `GET /{chain}/capabilities` | Profile, network, `service_key` and `custom_jets` |
| `POST /{chain}/contract` | The contract's `cmr` and `descriptor` |
| `POST /{chain}/evaluate` | Checks a transaction and runs the policy |
| `POST /{chain}/sign` | Does the same, then signs every contract input |

`evaluate` and `sign` take:

```json
{
  "contract": {
    "profile": "bitcoin-native",
    "network": "testnet4",
    "program": "<base64>",
    "service_key": "<x-only key>",
    "user_key": "[fingerprint/87h/1h/0h]tpub…",
    "recovery_key": "[fingerprint/87h/1h/0h]tpub…",
    "recovery_delay": { "blocks": 4320 }
  },
  "transaction": "<PSBT or PSET in base64>",
  "witnesses": { "0": "<base64>" }
}
```

`contract` takes the same object with only the `contract` field. `recovery_delay` can also be `{"intervals": n}`, in units of 512 seconds. `witnesses` is optional and maps input indexes to witnesses.

The reply has a `summary` of the transaction and the execution `costs` by input. `sign` adds `signatures`, each with `input`, `public_key` and `signature`. The client finalizes and broadcasts the transaction.

Errors have a readable `error` and a stable `code`:

| Status | Codes |
| --- | --- |
| 400 | `invalid_contract`, `invalid_program`, `wrong_network`, `wrong_service_key` |
| 410 | `profile_removed` |
| 422 | `policy_rejected`, `invalid_transaction`, `execution_limit`, `resource_limit` |
| 500 | `internal_error` |
| 503 | `busy` |
| 504 | `timeout` |

Malformed JSON gets a plain-text error.

## Operation

Each request runs in its own worker process with limited time and memory, so a program that crashes or never ends affects only its own request. Workers don't receive the key, but they run as the same system user.

Every signature is logged with its transaction ID, input and program.

If a user key is stolen, the thief can spend within the policy's limits until you stop the service. They can also keep restarting the recovery delay by paying coins back to the contract. The service can't block a single contract.

The service can read the amounts of the Liquid contracts it signs for.

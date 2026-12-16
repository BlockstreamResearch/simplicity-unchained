use std::{
    collections::BTreeMap,
    fs,
    io::Write as _,
    path::{Path as FilePath, PathBuf},
};

use anyhow::{Context as _, Result, bail, ensure};
use clap::{Args, Parser, Subcommand};
use serde_json::{Value, json};
use simplicity_unchained_client::{
    AccountKey, Approval, ApprovalRequest, Chain, CheckedSpend, Coins, Contract, ContractSpec,
    Cosigner, Delay, Digest, Error, Esplora, JetPlugin, Network, Path, Policy, Rules,
    approvals_witness,
    bitcoin::{self, Amount, FeeRate},
    kernel::Error as KernelError,
    kernel::simplicity::{
        base64::{Engine as _, engine::general_purpose::STANDARD},
        bitcoin::{
            Network as BitcoinNetwork, XOnlyPublicKey,
            address::NetworkUnchecked,
            consensus::serialize,
            secp256k1::{Keypair, Secp256k1, SecretKey},
        },
        elements::{
            AssetId,
            encode::serialize as serialize_liquid,
            secp256k1_zkp::rand::{RngCore as _, rngs::OsRng},
        },
    },
    liquid,
};

#[derive(Parser)]
#[command(
    version,
    about = "Add Simplicity policies to Bitcoin and Liquid wallets"
)]
pub struct Cli {
    /// Plugin with the service's custom jets, if the policy uses any. It's native code that runs
    /// with your rights, so use only plugins that you trust
    #[arg(long, global = true, value_name = "FILE")]
    jets: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create a secret seed file, for the user or for recovery
    KeyNew {
        /// File to create. It must not exist yet
        file: PathBuf,
    },
    /// Print the public account key of a seed file, for `contract-new`
    KeyShow {
        file: PathBuf,
        #[arg(long)]
        network: Network,
    },
    /// Print the SimplicityHL program of common rules
    Rules {
        #[arg(long)]
        network: Network,
        #[command(flatten)]
        rules: RuleArgs,
    },
    /// Create a contract file from a program
    ContractNew {
        #[arg(long)]
        network: Network,
        #[command(flatten)]
        program: ProgramArgs,
        /// The service's key, obtained from its operator through a trusted channel
        #[arg(long)]
        service_key: String,
        /// Output of `key-show` for the user's seed
        #[arg(long)]
        user_key: String,
        /// Output of `key-show` for the recovery seed
        #[arg(long)]
        recovery_key: String,
        /// The recovery key can spend alone after this many blocks
        #[arg(long, conflicts_with = "recovery_intervals")]
        recovery_blocks: Option<u16>,
        /// The same in intervals of 512 seconds. Better on Liquid
        #[arg(long)]
        recovery_intervals: Option<u16>,
        /// File to create. It's needed to spend and to recover, so back it up. It can't spend,
        /// but it reveals the contract's addresses and, on Liquid, its amounts
        #[arg(long)]
        out: PathBuf,
    },
    /// Check that a service can co-sign for a contract. Do this before funding
    Check {
        #[arg(long)]
        contract: PathBuf,
        #[arg(long)]
        service: String,
    },
    /// Print an address, the descriptor and the policy's commitment
    Address {
        #[arg(long)]
        contract: PathBuf,
        /// `0/index` to receive, `1/index` for change
        #[arg(long, default_value = "0/0")]
        path: Path,
    },
    /// List the contract's confirmed coins
    Coins {
        #[command(flatten)]
        source: CoinArgs,
    },
    /// Build a payment from the contract's largest coins
    Pay {
        #[command(flatten)]
        source: CoinArgs,
        /// `address:satoshis`, or `address:satoshis:asset` on Liquid. Repeatable
        #[arg(long = "to", required = true)]
        payments: Vec<String>,
        /// Contract address for what is left
        #[arg(long, default_value = "1/0")]
        change: Path,
        /// In sat/vB. Esplora's estimate for six blocks by default
        #[arg(long)]
        fee_rate: Option<f64>,
        /// Sequence number of the inputs, for policies that make coins wait: the number of
        /// blocks, or 4194304 plus the number of 512-second intervals
        #[arg(long)]
        sequence: Option<u32>,
    },
    /// Print what a transaction does, and run the policy if its program is given
    Review {
        #[command(flatten)]
        transaction: TransactionArgs,
    },
    /// Ask someone to approve a transaction
    ApprovalRequest {
        #[arg(long)]
        contract: PathBuf,
        /// Base64, or a file with the output of `pay`
        #[arg(long)]
        transaction: String,
    },
    /// Review an approval request, and sign it with `--key-file`
    Approve {
        /// The approver's own copy of the contract file
        #[arg(long)]
        contract: PathBuf,
        /// File with the output of `approval-request`
        request: PathBuf,
        /// The approver's secret key in hex. Without it, the request is only shown
        #[arg(long)]
        key_file: Option<PathBuf>,
    },
    /// Run the policy, get the service's signature, add the user's and finalize
    Cosign {
        #[command(flatten)]
        transaction: TransactionArgs,
        #[arg(long)]
        service: String,
        /// The user's seed file. Without it, the result still needs the user's signature
        #[arg(long)]
        seed: Option<PathBuf>,
    },
    /// Send the coins to an address with the recovery key, without the service
    Recover {
        #[command(flatten)]
        source: CoinArgs,
        /// The recovery seed file
        #[arg(long)]
        recovery_seed: PathBuf,
        /// Destination. On Liquid, one confidential address for every asset
        #[arg(long)]
        to: String,
        /// Liquid asset to recover, with L-BTC for the fee. Repeatable. All assets by default
        #[arg(long = "asset")]
        assets: Vec<AssetId>,
        #[arg(long)]
        fee_rate: Option<f64>,
    },
    /// Broadcast a finalized transaction
    Broadcast {
        /// Hex, or a file with the output of `cosign` or `recover`
        transaction: String,
        #[arg(long)]
        esplora: String,
    },
}

#[derive(Args)]
struct RuleArgs {
    /// At most this many satoshis may leave per transaction, counting the fee. On Liquid,
    /// `satoshis:asset` limits another asset than L-BTC
    #[arg(long)]
    limit: Vec<String>,
    /// Coins wait this many blocks before each spend
    #[arg(long, conflicts_with = "wait_intervals")]
    wait_blocks: Option<u16>,
    /// The same in intervals of 512 seconds
    #[arg(long)]
    wait_intervals: Option<u16>,
    /// Only these addresses and the contract itself can be paid
    #[arg(long)]
    pay_only: Vec<String>,
    /// Highest fee in satoshis
    #[arg(long)]
    max_fee: Option<u64>,
    /// Keys that approve transactions, as x-only public keys in hex
    #[arg(long)]
    approver: Vec<XOnlyPublicKey>,
    /// Approvals that a transaction needs. All approvers by default
    #[arg(long, requires = "approver")]
    threshold: Option<usize>,
}

#[derive(Args)]
struct ProgramArgs {
    /// SimplicityHL program, for example from `rules`
    #[arg(long)]
    source: PathBuf,
    /// Its parameters in simc's `.args` format
    #[arg(long)]
    args: Option<PathBuf>,
}

impl ProgramArgs {
    fn compile(&self, chain: Chain) -> Result<Policy> {
        let arguments = self.args.as_deref().map(read).transpose()?;
        Policy::compile_with(
            chain,
            &read(&self.source)?,
            arguments.as_deref().unwrap_or("{}"),
        )
        .with_context(|| format!("Failed to compile {}", self.source.display()))
    }
}

#[derive(Args)]
struct CoinArgs {
    #[arg(long)]
    contract: PathBuf,
    /// Esplora API, such as `https://mempool.space/testnet4/api`
    #[arg(long)]
    esplora: String,
    /// Stop searching for coins after this many unused addresses in a row. If coins seem to be
    /// missing, try a higher number, up to 100000
    #[arg(long, default_value_t = 20)]
    gap: u32,
}

impl CoinArgs {
    fn open(&self) -> Result<(Contract, Esplora)> {
        Ok((load(&self.contract)?, self.esplora()?))
    }

    fn esplora(&self) -> Result<Esplora> {
        Ok(Esplora::new(&self.esplora)?.gap(self.gap))
    }
}

#[derive(Args)]
struct TransactionArgs {
    #[arg(long)]
    contract: PathBuf,
    /// Base64, or a file with the output of `pay`
    #[arg(long)]
    transaction: String,
    /// The contract's program. Needed if it takes a witness
    #[arg(long)]
    source: Option<PathBuf>,
    /// Its parameters in simc's `.args` format
    #[arg(long, requires = "source")]
    args: Option<PathBuf>,
    /// Witness in simc's `.wit` format, used for every input
    #[arg(long, requires = "source", conflicts_with = "approval")]
    witness: Option<PathBuf>,
    /// Files with the output of `approve`, for policies made by `rules`
    #[arg(long, requires = "source", requires = "approver")]
    approval: Vec<PathBuf>,
    /// The policy's approvers, in the order given to `rules`
    #[arg(long)]
    approver: Vec<XOnlyPublicKey>,
}

impl TransactionArgs {
    /// The witness for every contract input.
    fn witnesses(
        &self,
        contract: &Contract,
        spend: &impl CheckedSpend,
    ) -> Result<BTreeMap<usize, Vec<u8>>> {
        let Some(source) = &self.source else {
            return Ok(BTreeMap::new());
        };
        let program = ProgramArgs {
            source: source.clone(),
            args: self.args.clone(),
        };
        let policy = program.compile(contract.chain())?;
        ensure!(
            policy.matches(contract.spec()),
            "{} isn't the contract's program",
            source.display()
        );
        let values = if !self.approver.is_empty() {
            let approvals: Vec<Approval> = self
                .approval
                .iter()
                .map(|file| parse(&read(file)?, file))
                .collect::<Result<_>>()?;
            let digest = spend.digest(spend.own_inputs()[0].index, Digest::Transaction)?;
            approvals_witness(&self.approver, digest, &approvals)?
        } else {
            self.witness
                .as_deref()
                .map(read)
                .transpose()?
                .unwrap_or_else(|| "{}".into())
        };
        let witness = policy.witness(&values)?;
        Ok(spend
            .own_inputs()
            .iter()
            .map(|input| (input.index, witness.clone()))
            .collect())
    }
}

/// Runs a generic function with the chain's transaction type.
macro_rules! on_chain {
    ($contract:expr, $function:ident($($argument:expr),*)) => {
        match $contract.chain() {
            Chain::Bitcoin => $function::<bitcoin::Spend>($($argument),*),
            Chain::Liquid => $function::<liquid::Spend>($($argument),*),
        }
    };
}

pub fn run(cli: Cli) -> Result<Value> {
    if let Some(file) = &cli.jets {
        JetPlugin::load(file, None)
            .with_context(|| format!("Failed to load {}", file.display()))?;
    }
    match cli.command {
        Command::KeyNew { file } => key_new(&file),
        Command::KeyShow { file, network } => {
            Ok(json!({ "key": account(&file, network)?.expression() }))
        }
        Command::Rules { network, rules } => {
            Ok(Value::String(build_rules(network, &rules)?.source()?))
        }
        Command::ContractNew {
            network,
            program,
            service_key,
            user_key,
            recovery_key,
            recovery_blocks,
            recovery_intervals,
            out,
        } => {
            let contract = Contract::from_spec(ContractSpec {
                profile: network.chain().profile().into(),
                network,
                program: program.compile(network.chain())?.program_base64(),
                service_key,
                user_key,
                recovery_key,
                recovery_delay: delay(recovery_blocks, recovery_intervals)
                    .context("Give --recovery-blocks or --recovery-intervals")?,
            })?;
            create(&out, &contract.to_json(), false)?;
            Ok(json!({
                "contract": out,
                "cmr": contract.cmr().to_string(),
                "descriptor": contract.descriptor(),
            }))
        }
        Command::Check { contract, service } => {
            Cosigner::new(&service)?.check(&load(&contract)?)?;
            Ok(json!({ "ok": true }))
        }
        Command::Address { contract, path } => {
            let contract = load(&contract)?;
            let address = match contract.chain() {
                Chain::Bitcoin => bitcoin::address(&contract, path)?.to_string(),
                Chain::Liquid => liquid::address(&contract, path)?.to_string(),
            };
            Ok(json!({
                "address": address,
                "path": path,
                "network": contract.network(),
                "cmr": contract.cmr().to_string(),
                "descriptor": contract.descriptor(),
            }))
        }
        Command::Coins { source } => coins(&source),
        Command::Pay {
            source,
            payments,
            change,
            fee_rate,
            sequence,
        } => pay(&source, &payments, change, fee_rate, sequence),
        Command::Review { transaction } => {
            let contract = load(&transaction.contract)?;
            on_chain!(contract, review(&contract, &transaction))
        }
        Command::ApprovalRequest {
            contract,
            transaction,
        } => {
            let contract = load(&contract)?;
            on_chain!(contract, approval_request(&contract, &transaction))
        }
        Command::Approve {
            contract,
            request,
            key_file,
        } => {
            let contract = load(&contract)?;
            let request: ApprovalRequest = parse(&read(&request)?, &request)?;
            let Some(file) = key_file else {
                let (summary, digest) = request.check(&contract)?;
                return Ok(json!({ "summary": summary, "digest": hex::encode(digest) }));
            };
            let key: SecretKey = read(&file)?
                .trim()
                .parse()
                .context("Invalid approver key file")?;
            let key = Keypair::from_secret_key(&Secp256k1::new(), &key);
            Ok(serde_json::to_value(request.approve(&contract, &key)?)?)
        }
        Command::Cosign {
            transaction,
            service,
            seed,
        } => {
            let contract = load(&transaction.contract)?;
            let cosigner = Cosigner::new(&service)?;
            let key = seed
                .map(|seed| account(&seed, contract.network()))
                .transpose()?;
            on_chain!(
                contract,
                cosign(&contract, &transaction, &cosigner, key.as_ref())
            )
        }
        Command::Recover {
            source,
            recovery_seed,
            to,
            assets,
            fee_rate,
        } => recover(&source, &recovery_seed, &to, &assets, fee_rate),
        Command::Broadcast {
            transaction,
            esplora,
        } => {
            let transaction = hex::decode(field(&transaction, "transaction_hex")?)
                .context("Invalid transaction hex")?;
            Ok(json!({ "txid": Esplora::new(&esplora)?.broadcast(&transaction)? }))
        }
    }
}

fn read(file: &FilePath) -> Result<String> {
    fs::read_to_string(file).with_context(|| format!("Failed to read {}", file.display()))
}

fn parse<T: serde::de::DeserializeOwned>(text: &str, file: &FilePath) -> Result<T> {
    serde_json::from_str(text).with_context(|| format!("Invalid file {}", file.display()))
}

/// Creates a file without replacing one, because lost keys and contracts mean lost coins.
fn create(file: &FilePath, text: &str, secret: bool) -> Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    if secret {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let _ = secret;
    options
        .open(file)
        .and_then(|mut file| file.write_all(format!("{text}\n").as_bytes()))
        .with_context(|| format!("Failed to create {}; it must not exist yet", file.display()))
}

/// Takes a value directly, or from a field of a JSON file that another command printed.
fn field(value: &str, name: &str) -> Result<String> {
    let path = FilePath::new(value);
    if !path.is_file() {
        return Ok(value.to_owned());
    }
    let file: Value = parse(&read(path)?, path)?;
    file[name]
        .as_str()
        .map(str::to_owned)
        .with_context(|| format!("{value} has no field '{name}'"))
}

fn load(file: &FilePath) -> Result<Contract> {
    Contract::from_json(&read(file)?).map_err(|error| {
        let name = file.display();
        let hint = match error {
            KernelError::Program(_) => format!(
                "Can't read the program in {name}. If it uses custom jets, give their plugin \
                 with --jets"
            ),
            _ => format!("Invalid contract file {name}"),
        };
        anyhow::Error::new(error).context(hint)
    })
}

fn key_new(file: &FilePath) -> Result<Value> {
    let mut seed = [0; 64];
    OsRng
        .try_fill_bytes(&mut seed)
        .context("Failed to read system randomness")?;
    create(file, &hex::encode(seed), true)?;
    Ok(json!({ "created": file }))
}

fn seed(file: &FilePath) -> Result<Vec<u8>> {
    let seed = hex::decode(read(file)?.trim())
        .ok()
        .filter(|seed| seed.len() == 64);
    seed.with_context(|| format!("{} isn't a seed file from `key-new`", file.display()))
}

/// BIP-87 account 0.
fn account(file: &FilePath, network: Network) -> Result<AccountKey> {
    let coin = match network {
        Network::Bitcoin => 0,
        Network::Liquid => 1776,
        _ => 1,
    };
    Ok(AccountKey::from_seed(
        &seed(file)?,
        network,
        &format!("87'/{coin}'/0'"),
    )?)
}

fn delay(blocks: Option<u16>, intervals: Option<u16>) -> Option<Delay> {
    blocks
        .map(Delay::Blocks)
        .or(intervals.map(Delay::Intervals))
}

fn bitcoin_address(text: &str, network: Network) -> Result<bitcoin::Address> {
    let network: BitcoinNetwork = network.bitcoin().context("Not a Bitcoin network")?;
    let address: simplicity_unchained_client::kernel::simplicity::bitcoin::Address<
        NetworkUnchecked,
    > = text
        .parse()
        .with_context(|| format!("Invalid address '{text}'"))?;
    address
        .require_network(network)
        .with_context(|| format!("'{text}' isn't an address of {network}"))
}

fn liquid_address(text: &str, network: Network) -> Result<liquid::Address> {
    let params = network.liquid().context("Not a Liquid network")?;
    liquid::Address::parse_with_params(text, params)
        .with_context(|| format!("Invalid address '{text}' for {network}"))
}

fn build_rules(network: Network, arguments: &RuleArgs) -> Result<Rules> {
    let mut rules = Rules::new(network);
    for limit in &arguments.limit {
        let (amount, asset) = limit.split_once(':').unwrap_or((limit, ""));
        let amount = amount
            .parse()
            .with_context(|| format!("Invalid limit '{limit}'"))?;
        rules = match asset {
            "" => rules.limit(amount),
            asset => rules.limit_asset(asset.parse().context("Invalid asset ID")?, amount),
        };
    }
    if let Some(delay) = delay(arguments.wait_blocks, arguments.wait_intervals) {
        rules = rules.wait(delay);
    }
    for address in &arguments.pay_only {
        rules = match network.chain() {
            Chain::Bitcoin => rules.pay_only(bitcoin_address(address, network)?.script_pubkey()),
            Chain::Liquid => rules.pay_only(
                liquid_address(address, network)?
                    .script_pubkey()
                    .into_bytes(),
            ),
        };
    }
    if let Some(fee) = arguments.max_fee {
        rules = rules.max_fee(fee);
    }
    if !arguments.approver.is_empty() {
        let threshold = arguments.threshold.unwrap_or(arguments.approver.len());
        rules = rules.approvals(threshold, arguments.approver.iter().copied());
    }
    Ok(rules)
}

fn coins(source: &CoinArgs) -> Result<Value> {
    let (contract, esplora) = source.open()?;
    let (coins, unreadable, unlisted): (Vec<_>, _, _) = match contract.chain() {
        Chain::Bitcoin => {
            let found = esplora.bitcoin_coins(&contract)?;
            let describe = |coin: &bitcoin::Coin| {
                json!({
                    "outpoint": coin.outpoint.to_string(),
                    "path": coin.path,
                    "value": coin.value.to_sat(),
                })
            };
            let coins = found.coins.iter().map(describe).collect();
            (coins, found.unreadable, found.unlisted)
        }
        Chain::Liquid => {
            let found = esplora.liquid_coins(&contract)?;
            let describe = |coin: &liquid::Coin| {
                json!({
                    "outpoint": coin.outpoint.to_string(),
                    "path": coin.path,
                    "value": coin.secrets.value,
                    "asset": coin.secrets.asset.to_string(),
                })
            };
            let coins = found.coins.iter().map(describe).collect();
            (coins, found.unreadable, found.unlisted)
        }
    };
    Ok(json!({ "coins": coins, "unreadable": unreadable, "unlisted": unlisted }))
}

/// In satoshis per 1000 virtual bytes.
fn fee_rate(esplora: &Esplora, chain: Chain, given: Option<f64>) -> Result<u64> {
    let rate = match given {
        Some(rate) => rate,
        None => esplora.fee_rate(chain, 6)?,
    };
    ensure!(
        rate.is_finite() && rate > 0.0 && rate <= 10_000.0,
        "Invalid fee rate"
    );
    Ok((rate * 1000.0).ceil() as u64)
}

/// Warns if the server kept coins back.
fn listed<C>(found: Coins<C>) -> Vec<C> {
    for path in found.unlisted {
        eprintln!("Warning: the Esplora server refused to list the coins at address {path}");
    }
    found.coins
}

fn pay(
    source: &CoinArgs,
    payments: &[String],
    change: Path,
    rate: Option<f64>,
    sequence: Option<u32>,
) -> Result<Value> {
    let (contract, mut esplora) = source.open()?;
    if let Some(delay) = sequence.and_then(Delay::from_sequence) {
        esplora = esplora.min_age(delay);
    }
    let network = contract.network();
    let rate = fee_rate(&esplora, contract.chain(), rate)?;
    let payments = payments
        .iter()
        .map(|payment| {
            let parts: Vec<_> = payment.split(':').collect();
            let amount: u64 = parts
                .get(1)
                .and_then(|amount| amount.parse().ok())
                .with_context(|| format!("Invalid payment '{payment}'"))?;
            Ok((parts[0], amount, parts.get(2).copied()))
        })
        .collect::<Result<Vec<_>>>()?;
    match contract.chain() {
        Chain::Bitcoin => {
            let mut builder =
                bitcoin::SpendBuilder::select(&contract, listed(esplora.bitcoin_coins(&contract)?))
                    .change(change)
                    .fee_rate(FeeRate::from_sat_per_kwu(rate.div_ceil(4)));
            if let Some(sequence) = sequence {
                builder = builder.sequence(sequence);
            }
            for (address, amount, asset) in payments {
                ensure!(asset.is_none(), "Bitcoin payments have no asset");
                builder = builder.pay(
                    &bitcoin_address(address, network)?,
                    Amount::from_sat(amount),
                );
            }
            show(bitcoin::Spend::new(&contract, builder.build()?)?)
        }
        Chain::Liquid => {
            let coins = listed(esplora.liquid_coins(&contract)?);
            let mut builder = liquid::SpendBuilder::select(&contract, coins)
                .change(change)
                .fee_rate(rate);
            if let Some(sequence) = sequence {
                builder = builder.sequence(sequence);
            }
            for (address, amount, asset) in payments {
                let asset = match asset {
                    Some(asset) => asset.parse().context("Invalid asset ID")?,
                    None => network.fee_asset().expect("Liquid has a fee asset"),
                };
                builder = builder.pay(&liquid_address(address, network)?, asset, amount);
            }
            show(liquid::Spend::new(&contract, builder.build()?)?)
        }
    }
}

fn show(spend: impl CheckedSpend) -> Result<Value> {
    Ok(json!({
        "transaction": STANDARD.encode(spend.to_bytes()),
        "summary": spend.summary(),
    }))
}

fn open<S: CheckedSpend>(contract: &Contract, transaction: &str) -> Result<S> {
    let bytes = STANDARD
        .decode(field(transaction, "transaction")?.trim())
        .context("Invalid transaction: expected base64 or a file")?;
    Ok(S::from_bytes(contract, &bytes)?)
}

fn review<S: CheckedSpend>(contract: &Contract, arguments: &TransactionArgs) -> Result<Value> {
    let spend: S = open(contract, &arguments.transaction)?;
    let policy = match arguments
        .witnesses(contract, &spend)
        .and_then(|witnesses| Ok(spend.evaluate_all(&witnesses)?))
    {
        Ok(costs) => json!({ "accepts": true, "costs": costs }),
        Err(error) => json!({ "accepts": false, "reason": format!("{error:#}") }),
    };
    Ok(json!({ "summary": spend.summary(), "policy": policy }))
}

fn approval_request<S: CheckedSpend>(contract: &Contract, transaction: &str) -> Result<Value> {
    let spend: S = open(contract, transaction)?;
    let input = spend.own_inputs()[0].index;
    Ok(serde_json::to_value(ApprovalRequest::new(
        contract,
        &spend,
        input,
        Digest::Transaction,
    ))?)
}

fn cosign<S: CheckedSpend>(
    contract: &Contract,
    arguments: &TransactionArgs,
    cosigner: &Cosigner,
    key: Option<&AccountKey>,
) -> Result<Value> {
    let spend: S = open(contract, &arguments.transaction)?;
    let witnesses = arguments.witnesses(contract, &spend)?;
    let mut spend = cosigner.cosign(contract, spend, &witnesses)?;
    let Some(key) = key else {
        return show(spend);
    };
    key.sign(&mut spend)?;
    Ok(json!({
        "txid": spend.summary().txid,
        "transaction_hex": hex::encode(spend.finalize()?),
        "summary": spend.summary(),
    }))
}

/// Coins and assets that one recovery transaction spends, so that it can be blinded and nodes
/// relay it.
const RECOVERY_COINS: usize = 200;
const RECOVERY_ASSETS: usize = 10;

/// The fee for one more input in a recovery transaction. Its size is about 85 vbytes. Coins
/// below this would cost more than they bring, and anyone can send them.
fn input_fee(rate: u64) -> u64 {
    (rate * 85).div_ceil(1000)
}

fn recover(
    source: &CoinArgs,
    recovery_seed: &FilePath,
    to: &str,
    assets: &[AssetId],
    rate: Option<f64>,
) -> Result<Value> {
    // Recovery has to work without the contract's plugin.
    let contract = Contract::from_json_for_recovery(&read(&source.contract)?)
        .with_context(|| format!("Invalid contract file {}", source.contract.display()))?;
    let esplora = source.esplora()?.min_age(contract.recovery_delay());
    let network = contract.network();
    let key = account(recovery_seed, network)?;
    let rate = fee_rate(&esplora, contract.chain(), rate)?;
    let nothing = |too_young: usize| {
        format!("No coin is older than the recovery delay; {too_young} are too young")
    };
    let mut warning = None;
    let (txid, transaction, fee, left, dust, too_young, unlisted) = match contract.chain() {
        Chain::Bitcoin => {
            ensure!(assets.is_empty(), "--asset is for Liquid");
            let found = esplora.bitcoin_coins(&contract)?;
            let mut coins = found.coins;
            ensure!(!coins.is_empty(), nothing(found.too_young));
            let count = coins.len();
            coins.retain(|coin| coin.value.to_sat() > input_fee(rate));
            let dust = count - coins.len();
            ensure!(
                !coins.is_empty(),
                "No coin is worth its fee at this fee rate"
            );
            coins.sort_by_key(|coin| std::cmp::Reverse(coin.value));
            let left = coins.split_off(coins.len().min(RECOVERY_COINS));
            let available: u64 = coins.iter().map(|coin| coin.value.to_sat()).sum();
            let transaction = bitcoin::SpendBuilder::new(&contract, coins)
                .fee_rate(FeeRate::from_sat_per_kwu(rate.div_ceil(4)))
                .rest_to(&bitcoin_address(to, network)?)
                .recover(&key)?;
            let paid: u64 = transaction.output.iter().map(|o| o.value.to_sat()).sum();
            (
                transaction.compute_txid().to_string(),
                serialize(&transaction),
                available - paid,
                left.len(),
                dust,
                found.too_young,
                found.unlisted,
            )
        }
        Chain::Liquid => {
            let found = esplora.liquid_coins(&contract)?;
            ensure!(!found.coins.is_empty(), nothing(found.too_young));
            let to = liquid_address(to, network)?;
            let mut coins = found.coins;
            let pays_fee = |coin: &liquid::Coin| Some(coin.secrets.asset) == network.fee_asset();
            let found_count = coins.len();
            coins.retain(|coin| !pays_fee(coin) || coin.secrets.value > input_fee(rate));
            let count = coins.len();
            let dust = found_count - count;
            let lbtc = coins.iter().filter(|coin| pays_fee(coin));
            let lbtc: Vec<_> = lbtc.map(|coin| coin.outpoint).collect();
            let transaction = recover_liquid(&contract, coins, assets, &to, &key, rate)?;
            let left = count - transaction.input.len();
            let spent = |coin| {
                let mut inputs = transaction.input.iter();
                inputs.any(|input| input.previous_output == coin)
            };
            if left > 0 && lbtc.into_iter().all(spent) {
                warning = Some(
                    "This spends the last L-BTC. The coins that are left need new L-BTC for \
                     their fee, which must first become older than the recovery delay. Recover \
                     the most important assets first.",
                );
            }
            (
                transaction.txid().to_string(),
                serialize_liquid(&transaction),
                transaction.all_fees().values().sum(),
                left,
                dust,
                found.too_young,
                found.unlisted,
            )
        }
    };
    Ok(json!({
        "txid": txid,
        "fee": fee,
        "delay": contract.recovery_delay(),
        // Run the command again for these.
        "coins_left": left,
        "dust": dust,
        "warning": warning,
        "too_young": too_young,
        "unlisted": unlisted,
        "transaction_hex": hex::encode(transaction),
    }))
}

/// Every transaction needs L-BTC for its fee. So while other coins remain, this spends only as
/// much L-BTC as it needs.
fn recover_liquid(
    contract: &Contract,
    coins: Vec<liquid::Coin>,
    wanted: &[AssetId],
    to: &liquid::Address,
    key: &AccountKey,
    rate: u64,
) -> Result<liquid::Transaction> {
    let fee_asset = contract
        .network()
        .fee_asset()
        .context("The contract isn't on Liquid")?;
    let (mut lbtc, mut others): (Vec<_>, Vec<_>) = coins
        .into_iter()
        .partition(|coin| coin.secrets.asset == fee_asset);
    if !wanted.is_empty() {
        others.retain(|coin| wanted.contains(&coin.secrets.asset));
    }
    let mut totals = BTreeMap::<AssetId, (usize, u128)>::new();
    for coin in &others {
        let (count, sum) = totals.entry(coin.secrets.asset).or_default();
        *count += 1;
        *sum += u128::from(coin.secrets.value);
    }
    // Anyone can send worthless assets, so don't guess which ones matter.
    let fits = totals.len() < RECOVERY_ASSETS && others.len() < RECOVERY_COINS;
    if !fits && (wanted.is_empty() || totals.len() >= RECOVERY_ASSETS) {
        let list: Vec<_> = totals
            .iter()
            .map(|(asset, (count, sum))| format!("{asset}: {sum} in {count} coins"))
            .collect();
        bail!(
            "One transaction can't hold everything. Choose up to {} assets with --asset:\n{}",
            RECOVERY_ASSETS - 1,
            list.join("\n")
        );
    }
    let size = |coin: &liquid::Coin| std::cmp::Reverse(coin.secrets.value);
    lbtc.sort_by_key(size);
    others.sort_by_key(size);
    others.truncate(RECOVERY_COINS - 1);
    let room = lbtc.len().min(RECOVERY_COINS - others.len());
    let is_last = fits && (wanted.is_empty() || wanted.contains(&fee_asset));
    let mut count = if is_last { room } else { room.min(1) };
    loop {
        let coins = lbtc[..count].iter().chain(&others).cloned();
        let result = liquid::SpendBuilder::new(contract, coins)
            .fee_rate(rate)
            .rest_to(to)
            .recover(key);
        match result {
            Err(Error::InsufficientFunds { .. }) if count < room => count += 1,
            result => return Ok(result?),
        }
    }
}

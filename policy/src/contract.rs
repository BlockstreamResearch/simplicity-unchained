use std::{fmt, str::FromStr, sync::OnceLock};

use serde::{Deserialize, Serialize, de::Error as _};
use simplicity::{
    Cmr,
    base64::{Engine as _, engine::general_purpose::STANDARD},
    bitcoin::{
        XOnlyPublicKey,
        bip32::{ChainCode, ChildNumber, DerivationPath, Fingerprint, KeySource, Xpriv, Xpub},
        hashes::{Hash, HashEngine, sha256},
        opcodes::all::{OP_CHECKSIG, OP_CHECKSIGADD, OP_CHECKSIGVERIFY, OP_CSV, OP_NUMEQUAL},
        script::Builder,
        secp256k1::{All, Parity, Scalar, Secp256k1, SecretKey},
    },
};

use crate::{Chain, Error, Network, Result, contract_error, engine::program_cmr};

/// Version of the file written by [`Contract::to_json`].
pub const CONTRACT_FORMAT: u32 = 1;

/// The BIP-341 point without a known secret key.
const UNSPENDABLE: &str = "50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0";
/// Key derivation hints examined per input or output.
const MAX_HINTS: usize = 8;

pub(crate) fn secp() -> &'static Secp256k1<All> {
    static SECP: OnceLock<Secp256k1<All>> = OnceLock::new();
    SECP.get_or_init(Secp256k1::new)
}

/// BIP-340 tagged hash.
pub(crate) fn tagged_hash(tag: &str, parts: &[&[u8]]) -> [u8; 32] {
    let tag = sha256::Hash::hash(tag.as_bytes());
    let mut engine = sha256::Hash::engine();
    engine.input(tag.as_byte_array());
    engine.input(tag.as_byte_array());
    parts.iter().for_each(|part| engine.input(part));
    sha256::Hash::from_engine(engine).to_byte_array()
}

/// How long a coin must be confirmed before the recovery key alone can spend it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Delay {
    Blocks(u16),
    /// Intervals of 512 seconds. Use it on Liquid, whose one-minute blocks make
    /// [`Delay::Blocks`] at most 45 days.
    Intervals(u16),
}

impl Delay {
    /// The input sequence that satisfies the delay, which is also the number in the script.
    pub fn sequence(self) -> u32 {
        match self {
            Self::Blocks(blocks) => blocks.into(),
            Self::Intervals(intervals) => 1 << 22 | u32::from(intervals),
        }
    }

    /// The age that an input with this sequence needs, if any.
    pub fn from_sequence(sequence: u32) -> Option<Self> {
        let count = sequence as u16;
        match (sequence >> 31, sequence >> 22 & 1) {
            (1, _) => None,
            (_, 0) => Some(Self::Blocks(count)),
            _ => Some(Self::Intervals(count)),
        }
    }
}

/// Position of an address in the contract's wallet: `0/index` for receiving, `1/index` for
/// change.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Path {
    pub change: bool,
    /// Below 2^31.
    pub index: u32,
}

impl Path {
    pub fn receive(index: u32) -> Self {
        Self {
            change: false,
            index,
        }
    }

    pub fn change(index: u32) -> Self {
        Self {
            change: true,
            index,
        }
    }

    fn children(self) -> Result<[ChildNumber; 2]> {
        [u32::from(self.change), self.index]
            .map(|child| ChildNumber::from_normal_idx(child).map_err(contract_error))
            .into_iter()
            .collect::<Result<Vec<_>>>()
            .map(|children| [children[0], children[1]])
    }

    /// Reads the last two steps of a derivation path in a PSBT.
    fn from_hint(path: &DerivationPath) -> Option<Self> {
        let [.., branch, index] = path.as_ref() else {
            return None;
        };
        match (branch, index) {
            (
                ChildNumber::Normal {
                    index: branch @ 0..=1,
                },
                ChildNumber::Normal { index },
            ) => Some(Self {
                change: *branch == 1,
                index: *index,
            }),
            _ => None,
        }
    }
}

impl fmt::Display for Path {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", u8::from(self.change), self.index)
    }
}

impl FromStr for Path {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self> {
        text.parse()
            .ok()
            .filter(|path: &DerivationPath| path.len() == 2)
            .and_then(|path| Self::from_hint(&path))
            .ok_or_else(|| contract_error(format!("invalid address path '{text}'")))
    }
}

impl Serialize for Path {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Path {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(D::Error::custom)
    }
}

/// Everything that defines a contract. It can't spend, but it reveals the contract's addresses
/// and, on Liquid, its amounts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContractSpec {
    /// `bitcoin-native` or `liquid-native`.
    pub profile: String,
    pub network: Network,
    /// The compiled program in base64, without its witness.
    pub program: String,
    /// The service's x-only base key in hex.
    pub service_key: String,
    /// The user's account key: `[fingerprint/path]xpub`. The origin is optional.
    pub user_key: String,
    /// The key that can spend alone after `recovery_delay`, in the same form.
    pub recovery_key: String,
    pub recovery_delay: Delay,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ContractFile {
    format: u32,
    contract: ContractSpec,
    cmr: String,
    descriptor: String,
}

/// A policy-controlled wallet. Construction derives and checks everything.
#[derive(Clone, Debug)]
pub struct Contract {
    spec: ContractSpec,
    program: Vec<u8>,
    cmr: Cmr,
    service_key: XOnlyPublicKey,
    user: (Option<KeySource>, Xpub),
    recovery: (Option<KeySource>, Xpub),
    commitment: [u8; 32],
    service_xpub: Xpub,
    unspendable_xpub: Xpub,
}

/// Keys and scripts of one address.
#[derive(Clone, Debug)]
pub struct Keys {
    pub path: Path,
    pub unspendable: XOnlyPublicKey,
    pub service: XOnlyPublicKey,
    pub user: XOnlyPublicKey,
    pub recovery: XOnlyPublicKey,
    /// `multi_a(2,service,user)`.
    pub cooperative_script: Vec<u8>,
    /// `and_v(v:pk(recovery),older(delay))`.
    pub recovery_script: Vec<u8>,
}

impl Contract {
    /// Decodes the program and derives the contract. See the crate documentation before
    /// calling this with a program from an untrusted source.
    pub fn from_spec(spec: ContractSpec) -> Result<Self> {
        let program = decode_program(&spec)?;
        let chain = spec.network.chain();
        let cmr = program_cmr(chain, &program)?;
        Self::with_cmr(spec, cmr.to_byte_array())
    }

    /// Derives the contract for a program whose commitment is already known. A wrong `cmr`
    /// gives a contract with different addresses.
    pub fn with_cmr(spec: ContractSpec, cmr: [u8; 32]) -> Result<Self> {
        let chain = spec.network.chain();
        if spec.profile != chain.profile() {
            return Err(contract_error(format!(
                "profile {:?} isn't supported on {}; expected '{}'",
                spec.profile.chars().take(50).collect::<String>(),
                spec.network,
                chain.profile()
            )));
        }
        let program = decode_program(&spec)?;
        let service_key: XOnlyPublicKey = spec
            .service_key
            .parse()
            .map_err(|error| contract_error(format!("service_key: {error}")))?;
        let user = parse_key(&spec.user_key, spec.network)
            .map_err(|error| contract_error(format!("user_key: {error}")))?;
        let recovery = parse_key(&spec.recovery_key, spec.network)
            .map_err(|error| contract_error(format!("recovery_key: {error}")))?;
        if user.1.public_key.x_only_public_key().0 == recovery.1.public_key.x_only_public_key().0 {
            return Err(contract_error("the user and recovery keys must differ"));
        }
        if matches!(spec.recovery_delay, Delay::Blocks(0) | Delay::Intervals(0)) {
            return Err(contract_error("the recovery delay must not be zero"));
        }

        let key_material = |key: &Xpub| {
            let mut bytes = key.chain_code.to_bytes().to_vec();
            bytes.extend(key.public_key.serialize());
            bytes
        };
        let commitment = tagged_hash(
            "SimplicityUnchained/NativeContract/v1",
            &[
                &chain.profile_hash(),
                &spec.network.genesis_hash(),
                &cmr,
                &key_material(&user.1),
                &key_material(&recovery.1),
                &spec.recovery_delay.sequence().to_be_bytes(),
            ],
        );
        let chain_code = ChainCode::from(tagged_hash(
            "SimplicityUnchained/NativeChainCode/v1",
            &[&commitment],
        ));
        let root = |key: XOnlyPublicKey| Xpub {
            network: spec.network.kind(),
            depth: 0,
            parent_fingerprint: Fingerprint::default(),
            child_number: ChildNumber::Normal { index: 0 },
            public_key: key.public_key(Parity::Even),
            chain_code,
        };
        let (tweaked, _) = service_key
            .add_tweak(secp(), &service_tweak(service_key, &commitment)?)
            .map_err(contract_error)?;
        let unspendable = UNSPENDABLE.parse().expect("constant point");
        Ok(Self {
            service_xpub: root(tweaked),
            unspendable_xpub: root(unspendable),
            program,
            cmr: Cmr::from_byte_array(cmr),
            service_key,
            user,
            recovery,
            commitment,
            spec,
        })
    }

    pub fn spec(&self) -> &ContractSpec {
        &self.spec
    }

    pub fn network(&self) -> Network {
        self.spec.network
    }

    pub fn chain(&self) -> Chain {
        self.spec.network.chain()
    }

    pub fn program(&self) -> &[u8] {
        &self.program
    }

    pub fn cmr(&self) -> Cmr {
        self.cmr
    }

    /// The service's base key, which the contract pins.
    pub fn service_key(&self) -> XOnlyPublicKey {
        self.service_key
    }

    pub fn recovery_delay(&self) -> Delay {
        self.spec.recovery_delay
    }

    /// Hash of everything that defines the contract, except for the service's base key. On
    /// Liquid the blinding key is derived from it, so show [`Contract::id`] to others instead.
    pub fn commitment(&self) -> [u8; 32] {
        self.commitment
    }

    /// The service's extended key for this contract.
    pub fn service_xpub(&self) -> &Xpub {
        &self.service_xpub
    }

    pub fn user_key(&self) -> &(Option<KeySource>, Xpub) {
        &self.user
    }

    pub fn recovery_key(&self) -> &(Option<KeySource>, Xpub) {
        &self.recovery
    }

    /// The secret side of [`Contract::service_xpub`]. Never disclose it or a key derived
    /// from it: the service's base key can be computed from any of them.
    pub fn service_xpriv(&self, base: &SecretKey) -> Result<Xpriv> {
        let (base_key, parity) = base.x_only_public_key(secp());
        if base_key != self.service_key {
            return Err(contract_error("the contract belongs to another service"));
        }
        let even = |key: SecretKey, parity| match parity {
            Parity::Even => key,
            Parity::Odd => key.negate(),
        };
        let tweaked = even(*base, parity)
            .add_tweak(&service_tweak(base_key, &self.commitment)?)
            .map_err(contract_error)?;
        let parity = tweaked.x_only_public_key(secp()).1;
        let xpriv = Xpriv {
            network: self.network().kind(),
            depth: 0,
            parent_fingerprint: Fingerprint::default(),
            child_number: ChildNumber::Normal { index: 0 },
            private_key: even(tweaked, parity),
            chain_code: self.service_xpub.chain_code,
        };
        if Xpub::from_priv(secp(), &xpriv) != self.service_xpub {
            return Err(contract_error("service key derivation mismatch"));
        }
        Ok(xpriv)
    }

    /// Derives the keys and scripts of one address.
    pub fn keys(&self, path: Path) -> Result<Keys> {
        let children = path.children()?;
        let derive = |key: &Xpub| {
            key.derive_pub(secp(), &children)
                .map(|key| key.public_key.x_only_public_key().0)
                .map_err(contract_error)
        };
        let service = derive(&self.service_xpub)?;
        let user = derive(&self.user.1)?;
        let recovery = derive(&self.recovery.1)?;
        Ok(Keys {
            path,
            unspendable: derive(&self.unspendable_xpub)?,
            service,
            user,
            recovery,
            cooperative_script: Builder::new()
                .push_x_only_key(&service)
                .push_opcode(OP_CHECKSIG)
                .push_x_only_key(&user)
                .push_opcode(OP_CHECKSIGADD)
                .push_int(2)
                .push_opcode(OP_NUMEQUAL)
                .into_script()
                .into_bytes(),
            recovery_script: Builder::new()
                .push_x_only_key(&recovery)
                .push_opcode(OP_CHECKSIGVERIFY)
                .push_int(self.spec.recovery_delay.sequence().into())
                .push_opcode(OP_CSV)
                .into_script()
                .into_bytes(),
        })
    }

    /// The addresses that a PSBT's `tap_key_origins` claim for an input or output, starting
    /// with the first receiving address. The claims aren't trusted: callers derive each
    /// address and compare scripts.
    pub(crate) fn hinted_paths<'a>(
        origins: impl Iterator<Item = &'a KeySource>,
    ) -> impl Iterator<Item = Path> {
        let mut paths = vec![Path::default()];
        for (_, path) in origins.take(MAX_HINTS) {
            paths.extend(Path::from_hint(path).filter(|path| !paths.contains(path)));
        }
        paths.into_iter()
    }

    /// The contract as a standard output descriptor with checksum. On Liquid it includes the
    /// blinding key.
    pub fn descriptor(&self) -> String {
        let descriptor = self.plain_descriptor();
        with_checksum(match self.blinding_key() {
            Some(key) => format!("ct(slip77({}),{descriptor})", hex::encode(key)),
            None => descriptor,
        })
    }

    /// Identifies the contract without revealing anything about it.
    pub fn id(&self) -> [u8; 32] {
        tagged_hash(
            "SimplicityUnchained/NativeContractId/v1",
            &[&self.commitment],
        )
    }

    /// The SLIP-77 master blinding key of a Liquid contract.
    ///
    /// It's derived from the contract, so recovery needs only the contract file and the recovery
    /// key, and the service can check that change is blinded for the contract. Otherwise someone
    /// with the user key could make the coins unspendable for everyone else.
    pub fn blinding_key(&self) -> Option<[u8; 32]> {
        (self.chain() == Chain::Liquid).then(|| {
            tagged_hash(
                "SimplicityUnchained/NativeBlindingKey/v1",
                &[&self.commitment],
            )
        })
    }

    fn plain_descriptor(&self) -> String {
        let prefix = match self.chain() {
            Chain::Bitcoin => "tr",
            Chain::Liquid => "eltr",
        };
        let key = |expression: &dyn fmt::Display| format!("{expression}/<0;1>/*");
        let expression = |(origin, key): &(Option<KeySource>, Xpub)| key_expression(origin, key);
        format!(
            "{prefix}({},{{multi_a(2,{},{}),and_v(v:pk({}),older({}))}})",
            key(&self.unspendable_xpub),
            key(&self.service_xpub),
            key(&expression(&self.user)),
            key(&expression(&self.recovery)),
            self.spec.recovery_delay.sequence(),
        )
    }

    /// The contract file. It's needed to spend and to recover. It can't spend, but it reveals
    /// the contract's addresses and, on Liquid, its amounts.
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(&ContractFile {
            format: CONTRACT_FORMAT,
            contract: self.spec.clone(),
            cmr: self.cmr.to_string(),
            descriptor: self.descriptor(),
        })
        .expect("contract files contain only strings and numbers")
    }

    /// Reads a contract file, derives the contract again and compares the result.
    ///
    /// Fails if the program uses custom jets that this process hasn't loaded.
    pub fn from_json(json: &str) -> Result<Self> {
        let file = ContractFile::parse(json)?;
        let contract = Self::from_spec(file.contract.clone())?;
        file.check(contract)
    }

    /// Like [`Contract::from_json`], but doesn't decode the program, so that recovery never
    /// depends on a custom jet plugin.
    ///
    /// A forged file can show a strict program next to the addresses of another one. Use the
    /// result only to recover coins. Never fund its addresses or approve its transactions.
    pub fn from_json_for_recovery(json: &str) -> Result<Self> {
        let file = ContractFile::parse(json)?;
        let cmr = file.cmr.parse::<Cmr>().map_err(contract_error)?;
        let contract = Self::with_cmr(file.contract.clone(), cmr.to_byte_array())?;
        file.check(contract)
    }
}

impl ContractFile {
    fn parse(json: &str) -> Result<Self> {
        let file: Self = serde_json::from_str(json).map_err(contract_error)?;
        match file.format {
            CONTRACT_FORMAT => Ok(file),
            format => Err(contract_error(format!(
                "unsupported contract file format {format}"
            ))),
        }
    }

    fn check(&self, contract: Contract) -> Result<Contract> {
        if contract.cmr.to_string() != self.cmr || contract.descriptor() != self.descriptor {
            return Err(contract_error(
                "the file's program or descriptor doesn't match its contract",
            ));
        }
        Ok(contract)
    }
}

impl PartialEq for Contract {
    fn eq(&self, other: &Self) -> bool {
        self.spec == other.spec && self.cmr == other.cmr
    }
}

fn decode_program(spec: &ContractSpec) -> Result<Vec<u8>> {
    let program = STANDARD
        .decode(&spec.program)
        .map_err(|error| contract_error(format!("program: {error}")))?;
    match program.is_empty() {
        true => Err(contract_error("program: empty")),
        false => Ok(program),
    }
}

fn service_tweak(base: XOnlyPublicKey, commitment: &[u8; 32]) -> Result<Scalar> {
    Scalar::from_be_bytes(tagged_hash(
        "SimplicityUnchained/NativeServiceKey/v1",
        &[&base.serialize(), commitment],
    ))
    .map_err(contract_error)
}

/// Writes an extended key with its origin: `[fingerprint/path]xpub`.
pub fn key_expression(origin: &Option<KeySource>, key: &Xpub) -> String {
    match origin {
        Some((fingerprint, path)) if path.is_empty() => format!("[{fingerprint}]{key}"),
        Some((fingerprint, path)) => format!("[{fingerprint}/{path}]{key}"),
        None => key.to_string(),
    }
}

fn parse_key(text: &str, network: Network) -> Result<(Option<KeySource>, Xpub), String> {
    let (origin, key) = match text.strip_prefix('[') {
        Some(rest) => {
            let (origin, key) = rest.split_once(']').ok_or("missing ']'")?;
            let (fingerprint, path) = origin.split_once('/').unwrap_or((origin, ""));
            let fingerprint = fingerprint
                .parse::<Fingerprint>()
                .map_err(|error| error.to_string())?;
            let path = match path {
                "" => DerivationPath::master(),
                path => path
                    .replace('h', "'")
                    .parse()
                    .map_err(|error: simplicity::bitcoin::bip32::Error| error.to_string())?,
            };
            (Some((fingerprint, path)), key)
        }
        None => (None, text),
    };
    let key: Xpub = key
        .parse()
        .map_err(|error: simplicity::bitcoin::bip32::Error| error.to_string())?;
    if key.network != network.kind() {
        return Err(format!("the extended key isn't for {network}"));
    }
    Ok((origin, key))
}

const INPUT_CHARSET: &str = "0123456789()[],'/*abcdefgh@:$%{}IJKLMNOPQRSTUVWXYZ&+-.;<=>?!^_|~ijklmnopqrstuvwxyzABCDEFGH`#\"\\ ";
const CHECKSUM_CHARSET: &[u8] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

fn poly_mod(mut c: u64, value: u64) -> u64 {
    let c0 = c >> 35;
    c = ((c & 0x7_ffff_ffff) << 5) ^ value;
    for (bit, generator) in [
        0xf5dee51989,
        0xa9fdca3312,
        0x1bab10e32d,
        0x3706b1677a,
        0x644d626ffd,
    ]
    .into_iter()
    .enumerate()
    {
        if c0 & (1 << bit) != 0 {
            c ^= generator;
        }
    }
    c
}

/// The 8-character BIP-380 checksum. Returns `None` for characters outside
/// the descriptor alphabet.
fn checksum(descriptor: &str) -> Option<String> {
    let (mut c, mut cls, mut clscount) = (1u64, 0u64, 0);
    for ch in descriptor.chars() {
        let pos = INPUT_CHARSET.find(ch)? as u64;
        c = poly_mod(c, pos & 31);
        cls = cls * 3 + (pos >> 5);
        clscount += 1;
        if clscount == 3 {
            c = poly_mod(c, cls);
            cls = 0;
            clscount = 0;
        }
    }
    if clscount > 0 {
        c = poly_mod(c, cls);
    }
    for _ in 0..8 {
        c = poly_mod(c, 0);
    }
    c ^= 1;
    Some(
        (0..8)
            .map(|j| CHECKSUM_CHARSET[((c >> (5 * (7 - j))) & 31) as usize] as char)
            .collect(),
    )
}

fn with_checksum(descriptor: String) -> String {
    let checksum = checksum(&descriptor).expect("descriptors use the BIP-380 character set");
    format!("{descriptor}#{checksum}")
}

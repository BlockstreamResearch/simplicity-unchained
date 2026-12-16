use std::fmt::Write as _;

use crate::{
    Chain, Delay, Policy, Result,
    error::invalid,
    kernel::{
        Network,
        simplicity::{
            bitcoin::{
                XOnlyPublicKey,
                hashes::{Hash, sha256},
            },
            elements::AssetId,
        },
    },
};

/// Common rules, combined into one policy. A transaction must satisfy all of them.
///
/// ```
/// use simplicity_unchained_client::{Delay, Network, Rules};
///
/// // At most 100,000 sats per transaction, and each coin rests for a day first.
/// let policy = Rules::new(Network::Testnet4)
///     .limit(100_000)
///     .wait(Delay::Blocks(144))
///     .compile()?;
/// # Ok::<(), simplicity_unchained_client::Error>(())
/// ```
///
/// Use [`Rules::source`] to read the SimplicityHL program, or as a start for your own.
#[derive(Clone, Debug)]
#[must_use]
pub struct Rules {
    network: Network,
    slots: usize,
    pay_only: Vec<Vec<u8>>,
    limits: Vec<(Option<AssetId>, u64)>,
    wait: Option<Delay>,
    max_fee: Option<u64>,
    approvals: Option<(usize, Vec<XOnlyPublicKey>)>,
}

impl Rules {
    /// Starts without rules. Add at least one before you compile.
    pub fn new(network: Network) -> Self {
        Self {
            network,
            slots: 16,
            pay_only: Vec::new(),
            limits: Vec::new(),
            wait: None,
            max_fee: None,
            approvals: None,
        }
    }

    /// Inputs and outputs that a transaction may have: 1 to 32, 16 by default. More slots cost
    /// more to evaluate.
    pub fn slots(mut self, slots: usize) -> Self {
        self.slots = slots;
        self
    }

    /// Every output must pay this script, another one added this way, or the contract. Needs
    /// [`Rules::max_fee`] or a limit, because otherwise all coins could be paid as a fee.
    ///
    /// On Liquid the payment must be explicit, so pay the unconfidential address. Otherwise
    /// someone with the user key could blind the payment so that the recipient can't spend it.
    /// Liquid needs a confidential output if an input is confidential, so leave some change.
    pub fn pay_only(mut self, script_pubkey: impl Into<Vec<u8>>) -> Self {
        self.pay_only.push(script_pubkey.into());
        self
    }

    /// At most this many satoshis may leave the contract per transaction, counting the fee. On
    /// Liquid this limits L-BTC.
    ///
    /// Someone with the user key can repeat a transaction. Add [`Rules::wait`] to slow that
    /// down.
    pub fn limit(mut self, amount: u64) -> Self {
        self.limits.push((self.network.fee_asset(), amount));
        self
    }

    /// Limits an issued asset on Liquid. Once any limit is set, contract coins of assets
    /// without a limit can't be spent.
    pub fn limit_asset(mut self, asset: AssetId, amount: u64) -> Self {
        self.limits.push((Some(asset), amount));
        self
    }

    /// A coin can only be spent this long after it confirmed. Change has to wait again. This
    /// applies to each coin, so several coins can be spent in the same period.
    pub fn wait(mut self, delay: Delay) -> Self {
        self.wait = Some(delay);
        self
    }

    /// The highest fee of a transaction, in satoshis.
    pub fn max_fee(mut self, amount: u64) -> Self {
        self.max_fee = Some(amount);
        self
    }

    /// At least `threshold` of these keys must approve the transaction. Use keys that sign
    /// nothing else. See [`crate::ApprovalRequest`].
    pub fn approvals(
        mut self,
        threshold: usize,
        keys: impl IntoIterator<Item = XOnlyPublicKey>,
    ) -> Self {
        self.approvals = Some((threshold, keys.into_iter().collect()));
        self
    }

    /// Compiles the rules to a policy.
    pub fn compile(&self) -> Result<Policy> {
        Policy::compile(self.network.chain(), &self.source()?)
    }

    /// The policy in SimplicityHL.
    pub fn source(&self) -> Result<String> {
        self.check()?;
        let liquid = self.network.chain() == Chain::Liquid;
        let mut functions = String::from(
            "fn not(bit: bool) -> bool { <u1>::into(jet::complement_1(<bool>::into(bit))) }\n\
             fn own(script: Option<u256>) -> bool {\n    \
                 jet::eq_256(unwrap(script), jet::current_script_hash())\n}\n",
        );
        let slots = self.slots;
        let mut main = format!(
            "fn main() {{\n    assert!(jet::le_32(jet::num_inputs(), {slots}));\n    \
             assert!(jet::le_32(jet::num_outputs(), {slots}));\n"
        );
        if let Some(fee) = self.max_fee {
            let jet = match self.network.fee_asset() {
                Some(asset) => format!("jet::total_fee({})", asset_word(asset)),
                None => "jet::fee()".into(),
            };
            let _ = writeln!(main, "    assert!(jet::le_64({jet}, {fee}));");
        }
        if let Some(delay) = self.wait {
            // `jet::check_lock_distance` isn't reliable on Liquid, so read the sequence.
            let (left, right) = match delay {
                Delay::Blocks(count) => {
                    (format!("assert!(jet::le_16({count}, lock))"), FAIL.into())
                }
                Delay::Intervals(count) => {
                    (FAIL.into(), format!("assert!(jet::le_16({count}, lock))"))
                }
            };
            let _ = write!(
                functions,
                "fn check_wait() {{\n    match jet::parse_sequence(jet::current_sequence()) {{\n        \
                 Some(lock: Either<Distance, Duration>) => match lock {{\n            \
                 Left(lock: Distance) => {left},\n            \
                 Right(lock: Duration) => {right},\n        }},\n        None => assert!(false),\n    }}\n}}\n"
            );
            main.push_str("    check_wait();\n");
        }
        if !self.pay_only.is_empty() {
            let mut allowed: Vec<_> = self
                .pay_only
                .iter()
                .map(|script| script_hash(script))
                .collect();
            if liquid {
                // The fee output has an empty script.
                allowed.push(script_hash(&[]));
            }
            functions.push_str(&allowlist(&allowed, liquid));
            for index in 0..slots {
                let _ = writeln!(main, "    check_output({index});");
            }
        }
        if !self.limits.is_empty() {
            functions.push_str(match liquid {
                true => LIQUID_SUMS,
                false => BITCOIN_SUMS,
            });
            if liquid {
                let known = self.limits.iter().filter_map(|(asset, _)| *asset);
                functions.push_str(&known_assets(known));
                for index in 0..slots {
                    let _ = writeln!(main, "    check_asset({index});");
                }
            }
            for (number, (asset, limit)) in self.limits.iter().enumerate() {
                let asset = asset.map(asset_word);
                let argument = asset.map(|asset| format!(", {asset}")).unwrap_or_default();
                for (name, function) in [("spent", "add_input"), ("back", "add_output")] {
                    let _ = writeln!(main, "    let {name}{number}_0: u64 = 0;");
                    for index in 0..slots {
                        let _ = writeln!(
                            main,
                            "    let {name}{number}_{}: u64 = {function}({index}, \
                             {name}{number}_{index}{argument});",
                            index + 1
                        );
                    }
                }
                let _ = writeln!(
                    main,
                    "    check_limit(spent{number}_{slots}, back{number}_{slots}, {limit});"
                );
            }
        }
        if let Some((threshold, keys)) = &self.approvals {
            functions.push_str(APPROVALS);
            let count = keys.len();
            let names: Vec<_> = (0..count).map(|index| format!("sig{index}")).collect();
            let _ = writeln!(main, "    let message: u256 = jet::tx_hash();");
            let _ = writeln!(
                main,
                "    let [{}]: [Option<Signature>; {count}] = witness::APPROVALS;",
                names.join(", ")
            );
            let _ = writeln!(main, "    let count0: u8 = 0;");
            for (index, key) in keys.iter().enumerate() {
                let _ = writeln!(
                    main,
                    "    let count{}: u8 = count_approval(count{index}, 0x{key}, message, sig{index});",
                    index + 1
                );
            }
            let _ = writeln!(main, "    assert!(jet::le_8({threshold}, count{count}));");
        }
        Ok(format!("{functions}{main}}}\n"))
    }

    fn check(&self) -> Result<()> {
        if !(1..=crate::MAX_INPUTS.min(crate::MAX_OUTPUTS)).contains(&self.slots) {
            return Err(invalid("slots must be 1 to 32"));
        }
        let no_rule = self.pay_only.is_empty()
            && self.limits.is_empty()
            && self.wait.is_none()
            && self.max_fee.is_none()
            && self.approvals.is_none();
        if no_rule {
            return Err(invalid("add at least one rule"));
        }
        if !self.pay_only.is_empty() && self.max_fee.is_none() && self.limits.is_empty() {
            return Err(invalid("pay_only needs max_fee or a limit"));
        }
        if self.pay_only.iter().any(Vec::is_empty) {
            return Err(invalid("pay_only needs a script, not an empty one"));
        }
        let mut assets = Vec::new();
        for (asset, _) in &self.limits {
            if asset.is_some() != (self.network.chain() == Chain::Liquid) {
                return Err(invalid("limit_asset is for Liquid"));
            }
            if assets.contains(asset) {
                return Err(invalid("each asset can have one limit"));
            }
            assets.push(*asset);
        }
        if let Some((threshold, keys)) = &self.approvals {
            if *threshold == 0 || *threshold > keys.len() || keys.len() > 16 {
                return Err(invalid(
                    "approvals need 1 to 16 keys and a threshold among them",
                ));
            }
            if (1..keys.len()).any(|index| keys[..index].contains(&keys[index])) {
                return Err(invalid("approval keys must be different"));
            }
        }
        Ok(())
    }
}

fn script_hash(script: &[u8]) -> String {
    let hash = sha256::Hash::hash(script);
    format!("0x{}", hex::encode(hash.to_byte_array()))
}

/// Asset IDs are displayed in reverse byte order.
fn asset_word(asset: AssetId) -> String {
    format!("0x{}", hex::encode(asset.to_byte_array()))
}

/// Nested matches that accept any of the values, or fail.
fn any_of(name: &str, values: &[String]) -> String {
    let (last, rest) = values.split_last().expect("at least one value");
    rest.iter().rev().fold(
        format!("assert!(jet::eq_256({name}, {last}))"),
        |otherwise, value| {
            format!(
                "match jet::eq_256({name}, {value}) {{\n        true => (),\n        \
                 false => {otherwise},\n    }}"
            )
        },
    )
}

fn allowlist(scripts: &[String], liquid: bool) -> String {
    // The service puts a nonce into every confidential output that it shows to the policy.
    let (check, readable) = match liquid {
        true => (
            " check_readable(index);",
            "fn check_readable(index: u32) {\n    match unwrap(jet::output_nonce(index)) {\n        \
             Some(nonce: Nonce) => assert!(false),\n        None => (),\n    }\n}\n",
        ),
        false => ("", ""),
    };
    format!(
        "{readable}fn check_recipient(script: u256) {{\n    {}\n}}\n\
         fn check_output(index: u32) {{\n    match jet::output_script_hash(index) {{\n        \
         Some(script: u256) => match own(Some(script)) {{\n            true => (),\n            \
         false => {{ check_recipient(script);{check} }},\n        }},\n        None => (),\n    }}\n}}\n",
        any_of("script", scripts)
    )
}

fn known_assets(assets: impl Iterator<Item = AssetId>) -> String {
    let assets: Vec<_> = assets.map(asset_word).collect();
    format!(
        "fn check_known(asset: u256) {{\n    {}\n}}\n\
         fn check_asset(index: u32) {{\n    match jet::input_amount(index) {{\n        \
         Some(coin: (Asset1, Amount1)) => match own(jet::input_script_hash(index)) {{\n            \
         true => {{\n                let (asset, amount): (Asset1, Amount1) = coin;\n                \
         check_known(unwrap_right::<(u1, u256)>(asset))\n            }},\n            \
         false => (),\n        }},\n        None => (),\n    }}\n}}\n",
        any_of("asset", &assets)
    )
}

const FAIL: &str = "assert!(false)";

const BITCOIN_SUMS: &str = "\
fn add(a: u64, b: u64) -> u64 {
    let (carry, sum): (bool, u64) = jet::add_64(a, b);
    assert!(not(carry));
    sum
}
fn add_input(index: u32, sum: u64) -> u64 {
    match jet::input_value(index) {
        Some(value: u64) => match own(jet::input_script_hash(index)) {
            true => add(sum, value),
            false => sum,
        },
        None => sum,
    }
}
fn add_output(index: u32, sum: u64) -> u64 {
    match jet::output_value(index) {
        Some(value: u64) => match own(jet::output_script_hash(index)) {
            true => add(sum, value),
            false => sum,
        },
        None => sum,
    }
}
fn check_limit(spent: u64, back: u64, limit: u64) {
    let (more_back, debit): (bool, u64) = jet::subtract_64(spent, back);
    match more_back {
        true => (),
        false => assert!(jet::le_64(debit, limit)),
    }
}
";

const LIQUID_SUMS: &str = "\
fn add(a: u64, b: u64) -> u64 {
    let (carry, sum): (bool, u64) = jet::add_64(a, b);
    assert!(not(carry));
    sum
}
fn add_coin(sum: u64, coin: (Asset1, Amount1), asset: u256) -> u64 {
    let (coin_asset, amount): (Asset1, Amount1) = coin;
    match jet::eq_256(unwrap_right::<(u1, u256)>(coin_asset), asset) {
        true => add(sum, unwrap_right::<(u1, u256)>(amount)),
        false => sum,
    }
}
fn add_input(index: u32, sum: u64, asset: u256) -> u64 {
    match jet::input_amount(index) {
        Some(coin: (Asset1, Amount1)) => match own(jet::input_script_hash(index)) {
            true => add_coin(sum, coin, asset),
            false => sum,
        },
        None => sum,
    }
}
fn add_output(index: u32, sum: u64, asset: u256) -> u64 {
    match jet::output_amount(index) {
        Some(coin: (Asset1, Amount1)) => match own(jet::output_script_hash(index)) {
            true => add_coin(sum, coin, asset),
            false => sum,
        },
        None => sum,
    }
}
fn check_limit(spent: u64, back: u64, limit: u64) {
    let (more_back, debit): (bool, u64) = jet::subtract_64(spent, back);
    match more_back {
        true => (),
        false => assert!(jet::le_64(debit, limit)),
    }
}
";

const APPROVALS: &str = "\
fn count_approval(count: u8, key: Pubkey, message: u256, maybe: Option<Signature>) -> u8 {
    match maybe {
        Some(signature: Signature) => {
            jet::bip_0340_verify((key, message), signature);
            let (carry, next): (bool, u8) = jet::increment_8(count);
            assert!(not(carry));
            next
        }
        None => count,
    }
}
";

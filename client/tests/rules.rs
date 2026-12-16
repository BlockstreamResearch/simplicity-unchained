//! Every rule, on both chains, through the SDK's own transaction builders.

#[path = "../../policy/tests/common/mod.rs"]
mod common;
mod liquid_coins;

use std::collections::BTreeMap;

use common::*;
use liquid_coins::{LiquidWallet, usdt};
use simplicity_unchained_client::{
    Approval, ApprovalRequest, Chain, CheckedSpend, Contract, ContractSpec, Delay, Digest, Error,
    Network, Path, Policy, Rules, approvals_witness,
    bitcoin::{self, Amount, OutPoint, ScriptBuf, SpendBuilder, Txid},
    kernel::simplicity::bitcoin::{Address, KnownHrp, hashes::Hash},
    liquid,
};

const BITCOIN: Network = Network::Testnet4;
const LIQUID: Network = Network::LiquidTestnet;
const DAY: Delay = Delay::Blocks(144);

fn contract(network: Network, policy: &Policy) -> Contract {
    Contract::from_spec(ContractSpec {
        program: policy.program_base64(),
        ..spec(network, "fn main() {}")
    })
    .unwrap()
}

fn payee(byte: u8) -> Address {
    let key = secret(byte).x_only_public_key(&secp()).0;
    Address::p2tr(&secp(), key, None, KnownHrp::Testnets)
}

fn coins(values: &[u64]) -> Vec<bitcoin::Coin> {
    values
        .iter()
        .enumerate()
        .map(|(index, value)| bitcoin::Coin {
            outpoint: OutPoint::new(Txid::from_byte_array([index as u8 + 1; 32]), 0),
            path: Path::receive(index as u32),
            value: Amount::from_sat(*value),
        })
        .collect()
}

struct Case {
    coins: Vec<u64>,
    pay: Vec<(Address, u64)>,
    sequence: u32,
}

impl Default for Case {
    fn default() -> Self {
        Self {
            coins: vec![600_000, 400_000],
            pay: vec![(payee(42), 50_000)],
            sequence: DAY.sequence(),
        }
    }
}

fn bitcoin_spend(policy: &Policy, case: Case) -> bitcoin::Spend {
    let contract = contract(BITCOIN, policy);
    let mut builder = SpendBuilder::new(&contract, coins(&case.coins))
        .change(Path::change(0))
        .sequence(case.sequence);
    for (address, value) in &case.pay {
        builder = builder.pay(address, Amount::from_sat(*value));
    }
    bitcoin::Spend::new(&contract, builder.build().unwrap()).unwrap()
}

/// Whether the policy accepts the transaction. Any error but a rejection fails the test.
fn accepts(policy: &Policy, case: Case) -> bool {
    decide(bitcoin_spend(policy, case).evaluate_all(&BTreeMap::new()))
}

fn decide<T>(result: Result<T, simplicity_unchained_client::kernel::Error>) -> bool {
    match result.map_err(Error::from) {
        Ok(_) => true,
        Err(error) if error.is_policy_rejection() => false,
        Err(error) => panic!("{error}"),
    }
}

#[test]
fn limit_counts_every_input_and_the_fee() {
    let policy = Rules::new(BITCOIN).limit(100_000).compile().unwrap();
    let pay = |value| Case {
        pay: vec![(payee(42), value)],
        ..Default::default()
    };
    let fee = bitcoin_spend(&policy, pay(50_000)).summary().fee;
    assert!(fee > 200 && fee < 400, "{fee}");
    assert!(accepts(&policy, pay(100_000 - fee)));
    assert!(!accepts(&policy, pay(100_001 - fee)));
    // Two payments count together.
    assert!(!accepts(
        &policy,
        Case {
            pay: vec![(payee(42), 60_000), (payee(43), 60_000)],
            ..Default::default()
        }
    ));
}

#[test]
fn wait_needs_the_right_kind_and_length_of_lock() {
    let sequences = |case: u32, policy: &Policy| {
        accepts(
            policy,
            Case {
                sequence: case,
                ..Default::default()
            },
        )
    };
    let blocks = Rules::new(BITCOIN).wait(DAY).compile().unwrap();
    for (sequence, expected) in [
        (144, true),
        (145, true),
        (143, false),
        (0, false),
        (0xffff_fffd, false),
        (Delay::Intervals(144).sequence(), false),
    ] {
        assert_eq!(sequences(sequence, &blocks), expected, "{sequence:#x}");
    }
    let intervals = Rules::new(BITCOIN)
        .wait(Delay::Intervals(170))
        .compile()
        .unwrap();
    for (sequence, expected) in [
        (Delay::Intervals(170).sequence(), true),
        (Delay::Intervals(169).sequence(), false),
        (170, false),
    ] {
        assert_eq!(sequences(sequence, &intervals), expected, "{sequence:#x}");
    }
}

#[test]
fn pay_only_checks_every_output() {
    let policy = Rules::new(BITCOIN)
        .pay_only(payee(42).script_pubkey())
        .pay_only(payee(43).script_pubkey())
        .max_fee(1_000)
        .compile()
        .unwrap();
    let pay = |keys: &[u8]| Case {
        pay: keys.iter().map(|key| (payee(*key), 50_000)).collect(),
        ..Default::default()
    };
    assert!(accepts(&policy, pay(&[42])));
    assert!(accepts(&policy, pay(&[43, 42])));
    assert!(!accepts(&policy, pay(&[44])));
    assert!(!accepts(&policy, pay(&[42, 43, 42, 43, 42, 44])));
}

#[test]
fn max_fee_is_absolute() {
    let policy = Rules::new(BITCOIN).max_fee(400).compile().unwrap();
    assert!(accepts(&policy, Case::default()));
    let one_coin_more = Case {
        coins: vec![400_000, 300_000, 300_000],
        ..Default::default()
    };
    assert!(!accepts(&policy, one_coin_more));
}

#[test]
fn slots_bound_inputs_and_outputs() {
    let policy = Rules::new(BITCOIN)
        .limit(1_000_000)
        .slots(2)
        .compile()
        .unwrap();
    assert!(accepts(&policy, Case::default()));
    let inputs = Case {
        coins: vec![300_000; 3],
        ..Default::default()
    };
    assert!(!accepts(&policy, inputs));
    let outputs = Case {
        pay: vec![(payee(42), 10_000), (payee(43), 10_000)],
        ..Default::default()
    };
    assert!(!accepts(&policy, outputs));
}

#[test]
fn rules_combine_and_stay_within_the_cost_limit() {
    let keys: Vec<_> = (1..=16)
        .map(|byte| secret(byte).x_only_public_key(&secp()).0)
        .collect();
    let everything = |network: Network| {
        (60..70)
            .fold(Rules::new(network), |rules, key| {
                rules.pay_only(payee(key).script_pubkey())
            })
            .limit(100_000)
            .wait(DAY)
            .max_fee(2_000)
            .approvals(9, keys.clone())
            .slots(32)
    };
    let policy = everything(BITCOIN).compile().unwrap();
    let spend = bitcoin_spend(
        &policy,
        Case {
            pay: vec![(payee(69), 50_000)],
            ..Default::default()
        },
    );
    let digest = spend.digest(0, Digest::Transaction).unwrap();
    let approvals = approve(&policy, BITCOIN, &spend, &[1, 2, 3, 4, 5, 6, 7, 8, 16]);
    let witness = policy
        .witness(&approvals_witness(&keys, digest, &approvals).unwrap())
        .unwrap();
    let cost = spend.evaluate(0, &witness).unwrap();
    println!("bitcoin: every rule with 32 slots costs {cost} milliweight");

    let policy = everything(LIQUID).limit_asset(usdt(), 5).compile().unwrap();
    let wallet = LiquidWallet::new(contract(LIQUID, &policy));
    let script = liquid::Script::from(payee(69).script_pubkey().into_bytes());
    let to = liquid::Address::from_script(&script, None, LIQUID.liquid().unwrap()).unwrap();
    let pset = liquid::SpendBuilder::new(&wallet.contract, wallet.coins.clone())
        .pay(&to, usdt(), 5)
        .change(Path::change(0))
        .sequence(DAY.sequence())
        .build()
        .unwrap();
    let spend = liquid::Spend::new(&wallet.contract, pset).unwrap();
    let digest = spend.digest(0, Digest::Transaction).unwrap();
    let approvals = approve(&policy, LIQUID, &spend, &[1, 2, 3, 4, 5, 6, 7, 8, 16]);
    let witness = policy
        .witness(&approvals_witness(&keys, digest, &approvals).unwrap())
        .unwrap();
    let cost = spend.evaluate(0, &witness).unwrap();
    println!("liquid: every rule with 32 slots costs {cost} milliweight");

    // A policy that could never run is refused before anyone funds it.
    let too_much = (1..=3).fold(everything(LIQUID), |rules, byte| {
        rules.limit_asset(liquid::AssetId::from_byte_array([byte; 32]), 5)
    });
    let error = Contract::from_spec(ContractSpec {
        program: too_much.compile().unwrap().program_base64(),
        ..spec(LIQUID, "fn main() {}")
    })
    .unwrap_err();
    assert!(error.to_string().contains("exceeds"), "{error}");
}

fn approve(
    policy: &Policy,
    network: Network,
    spend: &impl CheckedSpend,
    keys: &[u8],
) -> Vec<Approval> {
    let contract = contract(network, policy);
    let request = ApprovalRequest::new(&contract, spend, 0, Digest::Transaction);
    let json = serde_json::to_string(&request).unwrap();
    let request: ApprovalRequest = serde_json::from_str(&json).unwrap();
    let (summary, _) = request.check(&contract).unwrap();
    assert_eq!(summary, *spend.summary());
    keys.iter()
        .map(|key| {
            request
                .approve(&contract, &secret(*key).keypair(&secp()))
                .unwrap()
        })
        .collect()
}

#[test]
fn approvals_cover_one_transaction() {
    let keys = [1, 2, 3].map(|byte| secret(byte).x_only_public_key(&secp()).0);
    let policy = Rules::new(BITCOIN).approvals(2, keys).compile().unwrap();
    let pay = |value| {
        bitcoin_spend(
            &policy,
            Case {
                pay: vec![(payee(42), value)],
                ..Default::default()
            },
        )
    };
    let spend = pay(50_000);
    let digest = spend.digest(1, Digest::Transaction).unwrap();
    let witness = |approvals: &[Approval]| {
        let json = approvals_witness(&keys, digest, approvals).unwrap();
        policy.witness(&json).unwrap()
    };
    let witnesses = |approvals: &[Approval]| {
        let witness = witness(approvals);
        BTreeMap::from([(0, witness.clone()), (1, witness)])
    };
    let approvals = approve(&policy, BITCOIN, &spend, &[1, 2, 3]);
    for (pair, expected) in [
        (&approvals[..2], true),
        (&approvals[1..], true),
        (&approvals[..], true),
        (&approvals[..1], false),
        (&[], false),
    ] {
        assert_eq!(decide(spend.evaluate_all(&witnesses(pair))), expected);
    }
    // The same approver twice is one approval.
    let twice = [approvals[0].clone(), approvals[0].clone()];
    assert!(!decide(spend.evaluate_all(&witnesses(&twice))));
    // Approvals don't work for another transaction, and the SDK notices before the policy.
    let other = pay(50_001);
    assert!(!decide(other.evaluate_all(&witnesses(&approvals))));
    let other_digest = other.digest(0, Digest::Transaction).unwrap();
    assert!(approvals_witness(&keys, other_digest, &approvals).is_err());
    let stranger = approve(&policy, BITCOIN, &spend, &[4]);
    assert!(approvals_witness(&keys, digest, &stranger).is_err());

    // A request is tied to the approver's own contract file.
    let contract_b = contract(BITCOIN, &Rules::new(BITCOIN).limit(5).compile().unwrap());
    let request = ApprovalRequest::new(&contract_b, &spend, 0, Digest::Transaction);
    assert!(request.check(&contract(BITCOIN, &policy)).is_err());
}

#[test]
fn unsafe_rules_are_rejected() {
    let key = secret(1).x_only_public_key(&secp()).0;
    let script = ScriptBuf::from(vec![0x51]);
    let rules = Rules::new(BITCOIN);
    for (rules, reason) in [
        (rules.clone(), "at least one"),
        (rules.clone().pay_only(script), "max_fee or a limit"),
        (rules.clone().pay_only(vec![]).max_fee(1), "empty"),
        (rules.clone().limit(1).limit(2), "one limit"),
        (rules.clone().limit_asset(usdt(), 1), "Liquid"),
        (rules.clone().limit(1).slots(0), "slots"),
        (rules.clone().limit(1).slots(33), "slots"),
        (rules.clone().approvals(0, [key]), "threshold"),
        (rules.clone().approvals(2, [key]), "threshold"),
        (rules.clone().approvals(2, [key, key]), "different"),
    ] {
        let error = rules.compile().unwrap_err().to_string();
        assert!(error.contains(reason), "{error}");
    }
}

#[test]
fn liquid_limits_apply_per_asset() {
    let policy = Rules::new(LIQUID)
        .limit(1_000)
        .limit_asset(usdt(), 100_000)
        .wait(Delay::Intervals(10))
        .compile()
        .unwrap();
    let wallet = LiquidWallet::new(contract(LIQUID, &policy));
    let lbtc = LIQUID.fee_asset().unwrap();
    let decide = |asset, value, sequence: u32| {
        let spend = wallet.spend(&[(asset, value)], sequence).unwrap();
        assert_eq!(spend.own_inputs().len(), 2);
        assert!(
            spend
                .summary()
                .outputs
                .iter()
                .filter(|o| o.path.is_some())
                .count()
                == 2
        );
        decide(spend.evaluate_all(&BTreeMap::new()))
    };
    let wait = Delay::Intervals(10).sequence();
    assert!(decide(usdt(), 100_000, wait));
    assert!(!decide(usdt(), 100_001, wait));
    assert!(!decide(usdt(), 100_000, wait - 1));
    assert!(decide(lbtc, 100, wait));
    assert!(!decide(lbtc, 1_001, wait));
}

#[test]
fn liquid_coins_without_a_limit_cannot_be_spent() {
    let policy = Rules::new(LIQUID).limit(1_000).compile().unwrap();
    let wallet = LiquidWallet::new(contract(LIQUID, &policy));
    let sequence = 0xffff_fffd;
    let spend = wallet.spend(&[(usdt(), 1)], sequence).unwrap();
    assert!(!decide(spend.evaluate_all(&BTreeMap::new())));
    let lbtc = LIQUID.fee_asset().unwrap();
    let only_lbtc = wallet.spend_coins(&[1], &[(lbtc, 100)], sequence).unwrap();
    assert!(decide(only_lbtc.evaluate_all(&BTreeMap::new())));
}

#[test]
fn liquid_pay_only_and_fee() {
    let allowed = LiquidWallet::payee(42);
    let rules = Rules::new(LIQUID).pay_only(allowed.script_pubkey().into_bytes());
    let lbtc = LIQUID.fee_asset().unwrap();
    let decide = |max_fee, address: &liquid::Address| {
        let policy = rules.clone().max_fee(max_fee).compile().unwrap();
        let wallet = LiquidWallet::new(contract(LIQUID, &policy));
        let pset = liquid::SpendBuilder::new(&wallet.contract, wallet.coins.clone())
            .pay(address, lbtc, 100)
            .change(Path::change(0))
            .build()
            .unwrap();
        let spend = liquid::Spend::new(&wallet.contract, pset).unwrap();
        decide(spend.evaluate_all(&BTreeMap::new()))
    };
    assert!(decide(1_000, &allowed.to_unconfidential()));
    assert!(!decide(10, &allowed.to_unconfidential()));
    assert!(!decide(1_000, &LiquidWallet::payee(43).to_unconfidential()));
    // The policy can't check who can unblind a payment. It could be the sender instead of the
    // recipient, so confidential payments are refused.
    let mut stolen = allowed.clone();
    stolen.blinding_pubkey = LiquidWallet::payee(66).blinding_pubkey;
    assert!(!decide(1_000, &stolen));
    assert!(!decide(1_000, &allowed));
}

#[test]
fn liquid_approvals() {
    let keys = [1, 2].map(|byte| secret(byte).x_only_public_key(&secp()).0);
    let policy = Rules::new(LIQUID).approvals(2, keys).compile().unwrap();
    let wallet = LiquidWallet::new(contract(LIQUID, &policy));
    let spend = wallet.spend(&[(usdt(), 5)], 0xffff_fffd).unwrap();
    let approvals = approve(&policy, LIQUID, &spend, &[1, 2]);
    let digest = spend.digest(0, Digest::Transaction).unwrap();
    assert_eq!(digest, spend.digest(1, Digest::Transaction).unwrap());
    let witness = |approvals| {
        policy
            .witness(&approvals_witness(&keys, digest, approvals).unwrap())
            .unwrap()
    };
    spend.evaluate(0, &witness(&approvals)).unwrap();
    spend.evaluate(1, &witness(&approvals)).unwrap();
    assert!(!decide(spend.evaluate(0, &witness(&approvals[..1]))));
}

#[test]
fn policies_take_parameters_and_report_mistakes() {
    let source = "fn main() { assert!(jet::le_64(jet::fee(), param::MAX)); }";
    let parameters = Policy::parameters_of(Chain::Bitcoin, source).unwrap();
    assert_eq!(parameters[0].name, "MAX");
    let compile = |json: &str| Policy::compile_with(Chain::Bitcoin, source, json);
    let policy = compile(r#"{"MAX": {"value": "400", "type": "u64"}}"#).unwrap();
    assert!(accepts(&policy, Case::default()));
    let strict = compile(r#"{"MAX": {"value": "10", "type": "u64"}}"#).unwrap();
    assert!(!accepts(&strict, Case::default()));
    assert_ne!(policy.cmr(), strict.cmr());
    for json in ["{}", r#"{"OTHER": {"value": "1", "type": "u64"}}"#, "["] {
        assert!(matches!(compile(json), Err(Error::Compile(_))), "{json}");
    }
    assert!(matches!(
        policy.witness(r#"{"SIG": {"value": "1", "type": "u8"}}"#),
        Err(Error::Compile(_))
    ));
    // Bitcoin jets don't exist on Liquid.
    assert!(Policy::compile(Chain::Liquid, "fn main() { let fee: u64 = jet::fee(); }").is_err());
}

#![allow(dead_code)]

use simplicity_unchained_policy::{
    CheckedSpend, Contract, ContractSpec, Delay, Network, key_expression,
    simplicity::{
        base64::{Engine as _, engine::general_purpose::STANDARD},
        bitcoin::{
            bip32::{ChildNumber, DerivationPath, Xpriv, Xpub},
            secp256k1::{All, Keypair, Message, Secp256k1, SecretKey},
        },
    },
};
use simplicityhl::{
    Arguments, CompiledProgram,
    ast::{BitcoinJetHinter, ElementsJetHinter, JetHinter},
};

pub const ACCOUNT: &str = "87'/1'/0'";

pub fn secp() -> Secp256k1<All> {
    Secp256k1::new()
}

pub fn secret(byte: u8) -> SecretKey {
    SecretKey::from_slice(&[byte; 32]).unwrap()
}

pub fn master(network: Network, seed: u8) -> Xpriv {
    Xpriv::new_master(network.kind(), &[seed; 32]).unwrap()
}

pub fn account(network: Network, seed: u8) -> Xpriv {
    let path: DerivationPath = ACCOUNT.parse().unwrap();
    master(network, seed).derive_priv(&secp(), &path).unwrap()
}

pub fn account_key(network: Network, seed: u8) -> String {
    let secp = secp();
    let origin = (
        master(network, seed).fingerprint(&secp),
        ACCOUNT.parse().unwrap(),
    );
    key_expression(
        &Some(origin),
        &Xpub::from_priv(&secp, &account(network, seed)),
    )
}

pub const SERVICE: u8 = 7;
pub const USER: u8 = 8;
pub const RECOVERY: u8 = 9;

pub fn compile(network: Network, source: &str) -> (CompiledProgram, Vec<u8>) {
    let hinter: Box<dyn JetHinter> = match network.liquid() {
        Some(_) => Box::new(ElementsJetHinter),
        None => Box::new(BitcoinJetHinter),
    };
    let program = CompiledProgram::new(source, Arguments::default(), false, hinter).unwrap();
    let bytes = program.commit().to_vec_without_witness();
    (program, bytes)
}

pub fn spec(network: Network, source: &str) -> ContractSpec {
    ContractSpec {
        profile: network.chain().profile().into(),
        network,
        program: STANDARD.encode(compile(network, source).1),
        service_key: secret(SERVICE).x_only_public_key(&secp()).0.to_string(),
        user_key: account_key(network, USER),
        recovery_key: account_key(network, RECOVERY),
        recovery_delay: Delay::Blocks(144),
    }
}

pub fn contract(network: Network, source: &str) -> Contract {
    Contract::from_spec(spec(network, source)).unwrap()
}

/// Signs every contract input as the service and as the user.
pub fn sign(contract: &Contract, spend: &mut impl CheckedSpend) {
    let secp = secp();
    let service = contract.service_xpriv(&secret(SERVICE)).unwrap();
    let user = account(contract.network(), USER);
    for input in spend.own_inputs().to_vec() {
        let path = [
            ChildNumber::from_normal_idx(input.keys.path.change.into()).unwrap(),
            ChildNumber::from_normal_idx(input.keys.path.index).unwrap(),
        ];
        let message = Message::from_digest(spend.sighash(input.index).unwrap());
        for (key, name) in [(service, input.keys.service), (user, input.keys.user)] {
            let pair: Keypair = key.derive_priv(&secp, &path).unwrap().to_keypair(&secp);
            assert_eq!(pair.x_only_public_key().0, name);
            let signature = secp.sign_schnorr(&message, &pair);
            spend.add_signature(input.index, name, signature).unwrap();
        }
    }
}

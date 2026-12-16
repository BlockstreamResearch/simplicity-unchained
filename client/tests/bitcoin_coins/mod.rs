#![allow(dead_code)]

//! A contract with coins, opened in BDK.

use simplicity_unchained_client::{
    Contract, Network, Path,
    bitcoin::{
        Address, Amount, FeeRate, OutPoint, Psbt, ScriptBuf, Sequence, Spend, Transaction, TxOut,
        Txid,
        bdk_wallet::{Wallet, descriptor::Condition},
        output, wallet, with_service,
    },
    kernel::simplicity::bitcoin::{TxIn, absolute::LockTime, hashes::Hash, transaction::Version},
};

/// A transaction that pays these scripts, from coins that don't exist.
pub fn payment(outputs: &[(ScriptBuf, u64)]) -> Transaction {
    Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::new(Txid::from_byte_array([9; 32]), 0),
            ..Default::default()
        }],
        output: outputs
            .iter()
            .map(|(script_pubkey, value)| TxOut {
                value: Amount::from_sat(*value),
                script_pubkey: script_pubkey.clone(),
            })
            .collect(),
    }
}

pub struct BitcoinWallet {
    pub contract: Contract,
    pub wallet: Wallet,
    pub funding: Transaction,
}

impl BitcoinWallet {
    pub fn new(contract: Contract, coins: &[(Path, u64)]) -> Self {
        assert_eq!(contract.network(), Network::Testnet4);
        let outputs: Vec<_> = coins
            .iter()
            .map(|(path, value)| (output(&contract, *path).unwrap().script_pubkey, *value))
            .collect();
        let funding = payment(&outputs);
        let mut wallet = wallet(&contract)
            .unwrap()
            .create_wallet_no_persist()
            .unwrap();
        wallet.apply_unconfirmed_txs([(funding.clone(), 1)]);
        assert_eq!(wallet.list_unspent().count(), coins.len());
        Self {
            contract,
            wallet,
            funding,
        }
    }

    /// Spends every coin. What is left is change.
    pub fn psbt(
        &mut self,
        payments: &[(Address, u64)],
        condition: Condition,
        sequence: Option<u32>,
    ) -> Psbt {
        let coins: Vec<_> = self
            .wallet
            .list_unspent()
            .map(|coin| coin.outpoint)
            .collect();
        let mut builder = self.wallet.build_tx();
        builder
            .set_condition(condition)
            .fee_rate(FeeRate::BROADCAST_MIN)
            .add_utxos(&coins)
            .unwrap()
            .manually_selected_only();
        if let Some(sequence) = sequence {
            builder.set_exact_sequence(Sequence(sequence));
        }
        for (address, value) in payments {
            builder.add_recipient(address.script_pubkey(), Amount::from_sat(*value));
        }
        builder.finish().unwrap()
    }

    pub fn spend(&mut self, payments: &[(Address, u64)], sequence: Option<u32>) -> Spend {
        let psbt = self.psbt(payments, with_service(None), sequence);
        Spend::new(&self.contract, psbt).unwrap()
    }

    /// What the transaction's inputs spend.
    pub fn spent(&self, tx: &Transaction) -> Vec<TxOut> {
        let coin = |input: &TxIn| self.funding.output[input.previous_output.vout as usize].clone();
        tx.input.iter().map(coin).collect()
    }
}

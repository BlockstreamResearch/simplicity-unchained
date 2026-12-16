use crate::{
    CheckedSpend, Network, Path, Result,
    error::invalid,
    kernel::{
        key_expression,
        simplicity::bitcoin::{
            NetworkKind,
            bip32::{ChildNumber, DerivationPath, Fingerprint, Xpriv, Xpub},
            secp256k1::{All, Keypair, Message, Secp256k1},
        },
    },
};

/// The user's or the recovery account key, held in memory and erased on drop.
///
/// [`AccountKey::expression`] gives the public key for a contract. On Bitcoin, BDK or the device
/// that holds the key signs. [`AccountKey::sign`] is for Liquid, and for applications that keep
/// only the account key.
pub struct AccountKey {
    fingerprint: Fingerprint,
    path: DerivationPath,
    account: Xpriv,
    secp: Secp256k1<All>,
}

impl AccountKey {
    /// Derives the account from a BIP-32 master key. A common path is `87'/1'/0'` (`87'/0'/0'`
    /// on mainnet). Use a different key or path for recovery.
    pub fn new(master: &Xpriv, path: &str) -> Result<Self> {
        let secp = Secp256k1::new();
        let path: DerivationPath = path.parse().map_err(invalid)?;
        Ok(Self {
            fingerprint: master.fingerprint(&secp),
            account: master.derive_priv(&secp, &path).map_err(invalid)?,
            path,
            secp,
        })
    }

    /// Derives the account from a BIP-39 or other seed.
    pub fn from_seed(seed: &[u8], network: Network, path: &str) -> Result<Self> {
        let kind: NetworkKind = network.kind();
        Self::new(&Xpriv::new_master(kind, seed).map_err(invalid)?, path)
    }

    /// The public key in the form that contracts take: `[fingerprint/path]xpub`.
    pub fn expression(&self) -> String {
        key_expression(
            &Some((self.fingerprint, self.path.clone())),
            &Xpub::from_priv(&self.secp, &self.account),
        )
    }

    pub(crate) fn keypair(&self, path: Path) -> Result<Keypair> {
        let children =
            [u32::from(path.change), path.index].map(|index| ChildNumber::Normal { index });
        Ok(self
            .account
            .derive_priv(&self.secp, &children)
            .map_err(invalid)?
            .to_keypair(&self.secp))
    }

    /// Adds the user's signature to every contract input.
    pub fn sign(&self, spend: &mut impl CheckedSpend) -> Result<()> {
        for input in spend.own_inputs().to_vec() {
            let pair = self.keypair(input.keys.path)?;
            let key = pair.x_only_public_key().0;
            if key != input.keys.user {
                return Err(invalid("this isn't the contract's user key"));
            }
            let message = Message::from_digest(spend.sighash(input.index)?);
            let signature = self.secp.sign_schnorr(&message, &pair);
            spend.add_signature(input.index, key, signature)?;
        }
        Ok(())
    }
}

impl Drop for AccountKey {
    fn drop(&mut self) {
        self.account.private_key.non_secure_erase();
    }
}

impl std::fmt::Debug for AccountKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("AccountKey")
            .field(&self.expression())
            .finish()
    }
}

//! Asking the service to co-sign, without depending on an HTTP library.

use std::collections::BTreeMap;

use crate::{
    CheckedSpend, Contract, Error, Result,
    api::{self, Capabilities, ContractResponse, ErrorResponse, SignResponse, TransactionRequest},
};

/// One request for the service's signatures. It performs no I/O: send [`CosignRequest::body`]
/// to [`CosignRequest::path`] with `POST`, and pass the answer to
/// [`CosignRequest::finish`].
pub struct CosignRequest<S> {
    path: String,
    body: String,
    spend: S,
    costs: BTreeMap<usize, u32>,
}

impl<S: CheckedSpend> CosignRequest<S> {
    /// Runs the policy locally for every contract input and prepares the request. Inputs
    /// without an entry in `witnesses` get an empty witness.
    pub fn new(
        contract: &Contract,
        spend: S,
        witnesses: &BTreeMap<usize, Vec<u8>>,
    ) -> Result<Self> {
        let costs = spend.evaluate_all(witnesses)?;
        let request = TransactionRequest::new(
            contract.spec().clone(),
            &spend.to_unsigned_bytes(),
            witnesses,
        );
        Ok(Self {
            path: format!("{}/{}/sign", api::PREFIX, contract.chain()),
            body: serde_json::to_string(&request).expect("requests are valid JSON"),
            spend,
            costs,
        })
    }

    /// Path of the request at the service.
    pub fn path(&self) -> &str {
        &self.path
    }

    /// JSON, so send it with the content type `application/json`.
    pub fn body(&self) -> &str {
        &self.body
    }

    /// Checks the service's answer and adds its signatures.
    pub fn finish(mut self, status: u16, body: &[u8]) -> Result<S> {
        let response: SignResponse = decode(status, body)?;
        if response.summary != *self.spend.summary() || response.costs != self.costs {
            return Err(Error::Untrusted(
                "it evaluated the transaction differently".into(),
            ));
        }
        let inputs: Vec<_> = self
            .spend
            .own_inputs()
            .iter()
            .map(|input| (input.index, input.keys.service))
            .collect();
        for (index, key) in inputs {
            let signature = response
                .signatures
                .iter()
                .find(|signature| signature.input == index)
                .ok_or_else(|| Error::Untrusted(format!("no signature for input {index}")))?;
            let signature = signature
                .signature
                .parse()
                .map_err(|error| Error::Untrusted(format!("malformed signature: {error}")))?;
            self.spend
                .add_signature(index, key, signature)
                .map_err(|error| Error::Untrusted(error.to_string()))?;
        }
        Ok(self.spend)
    }
}

/// Reads an answer of the service, or the error it reports.
fn decode<T: serde::de::DeserializeOwned>(status: u16, body: &[u8]) -> Result<T> {
    if status != 200 {
        let error = serde_json::from_slice::<ErrorResponse>(body).ok();
        return Err(Error::Service {
            status,
            message: match &error {
                Some(error) => error.error.clone(),
                None => String::from_utf8_lossy(&body[..body.len().min(200)]).into_owned(),
            },
            code: error.map(|error| error.code),
        });
    }
    serde_json::from_slice(body)
        .map_err(|error| Error::Transport(format!("unreadable answer: {error}")))
}

/// Checks `GET capabilities` against a contract: same rules, network and pinned key.
pub fn check_capabilities(contract: &Contract, status: u16, body: &[u8]) -> Result<()> {
    let mut actual: Capabilities = decode(status, body)?;
    // Contracts with custom jets are checked by deriving them; see `check_contract`.
    actual.custom_jets.clear();
    let expected = Capabilities::new(contract.network(), contract.service_key().to_string());
    if actual != expected {
        return Err(Error::Untrusted(format!(
            "it runs {actual:?}, but the contract needs {expected:?}"
        )));
    }
    Ok(())
}

/// Checks `POST contract`: the service derives the same wallet. Do this before funding.
pub fn check_contract(contract: &Contract, status: u16, body: &[u8]) -> Result<()> {
    let actual: ContractResponse = decode(status, body)?;
    if actual.descriptor != contract.descriptor() || actual.cmr != contract.cmr().to_string() {
        return Err(Error::Untrusted("it derives another contract".into()));
    }
    Ok(())
}

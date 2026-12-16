//! HTTP clients of the co-signing service. All checks are in `cosign`.

use std::collections::BTreeMap;

use crate::{
    CheckedSpend, Contract, CosignRequest, Error, Result, api, check_capabilities, check_contract,
    error::invalid,
};

/// More than the hex of the largest transaction.
#[cfg(not(target_arch = "wasm32"))]
const MAX_ANSWER_BYTES: usize = 10 * 1024 * 1024;

pub(crate) const JSON: (&str, &str) = ("content-type", "application/json");

/// Accepts an HTTP(S) origin, or with `path` also a base path.
pub(crate) fn base_url(text: &str, path: bool) -> Result<String> {
    let url: reqwest::Url = text
        .parse()
        .map_err(|error| invalid(format!("invalid URL '{text}': {error}")))?;
    let plain = matches!(url.scheme(), "http" | "https")
        && (path || url.path() == "/")
        && url.query().is_none()
        && url.fragment().is_none()
        && url.username().is_empty()
        && url.password().is_none();
    match plain {
        true => Ok(url.as_str().trim_end_matches('/').to_owned()),
        false => Err(invalid(format!(
            "'{text}' must be a plain HTTP(S) address without credentials or a query"
        ))),
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn check_size(size: usize) -> Result<()> {
    match size <= MAX_ANSWER_BYTES {
        true => Ok(()),
        false => Err(Error::Transport("the answer is too large".into())),
    }
}

/// Reads an answer without letting the server fill the memory.
#[cfg(feature = "blocking")]
pub(crate) fn read(response: reqwest::blocking::Response) -> Result<(u16, Vec<u8>)> {
    use std::io::Read as _;
    let status = response.status().as_u16();
    let mut body = Vec::new();
    response
        .take(MAX_ANSWER_BYTES as u64 + 1)
        .read_to_end(&mut body)
        .map_err(|error| Error::Transport(format!("can't read the answer: {error}")))?;
    check_size(body.len())?;
    Ok((status, body))
}

/// Keeps the cause, such as a refused connection, which `reqwest` leaves out of its message.
pub(crate) fn transport(error: reqwest::Error) -> Error {
    let mut message = error.to_string();
    let mut source = std::error::Error::source(&error);
    while let Some(cause) = source {
        message = format!("{message}: {cause}");
        source = cause.source();
    }
    Error::Transport(message)
}

fn url(origin: &str, contract: &Contract, operation: &str) -> String {
    format!(
        "{origin}{}/{}/{operation}",
        api::PREFIX,
        contract.chain().name()
    )
}

fn contract_body(contract: &Contract) -> String {
    let request = api::ContractRequest {
        contract: contract.spec().clone(),
    };
    serde_json::to_string(&request).expect("requests are valid JSON")
}

/// Blocking client of a co-signing service. Don't use it inside an async runtime.
#[cfg(feature = "blocking")]
#[derive(Clone, Debug)]
pub struct Cosigner {
    http: reqwest::blocking::Client,
    origin: String,
}

#[cfg(feature = "blocking")]
impl Cosigner {
    /// Connects to an HTTP(S) origin, such as `https://cosigner.example`.
    pub fn new(origin: &str) -> Result<Self> {
        let http = reqwest::blocking::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(transport)?;
        Self::with_client(origin, http)
    }

    /// Uses your own HTTP client, for example with a proxy or an authorization header.
    pub fn with_client(origin: &str, http: reqwest::blocking::Client) -> Result<Self> {
        let origin = base_url(origin, false)?;
        Ok(Self { http, origin })
    }

    fn send(&self, request: reqwest::blocking::RequestBuilder) -> Result<(u16, Vec<u8>)> {
        read(request.send().map_err(transport)?)
    }

    fn post(&self, url: String, body: String) -> Result<(u16, Vec<u8>)> {
        self.send(self.http.post(url).header(JSON.0, JSON.1).body(body))
    }

    /// Checks that the service has the contract's rules, network and key, and derives the same
    /// wallet. Call it before funding a contract.
    pub fn check(&self, contract: &Contract) -> Result<()> {
        let (status, body) =
            self.send(self.http.get(url(&self.origin, contract, "capabilities")))?;
        check_capabilities(contract, status, &body)?;
        let (status, body) = self.post(
            url(&self.origin, contract, "contract"),
            contract_body(contract),
        )?;
        check_contract(contract, status, &body)
    }

    /// Runs the policy locally, asks for the service's signatures and checks them.
    pub fn cosign<S: CheckedSpend>(
        &self,
        contract: &Contract,
        spend: S,
        witnesses: &BTreeMap<usize, Vec<u8>>,
    ) -> Result<S> {
        let request = CosignRequest::new(contract, spend, witnesses)?;
        let url = format!("{}{}", self.origin, request.path());
        let (status, body) = self.post(url, request.body().to_owned())?;
        request.finish(status, &body)
    }
}

/// Async client of a co-signing service.
#[cfg(feature = "async")]
#[derive(Clone, Debug)]
pub struct AsyncCosigner {
    http: reqwest::Client,
    origin: String,
}

#[cfg(feature = "async")]
impl AsyncCosigner {
    /// Connects to an HTTP(S) origin, such as `https://cosigner.example`.
    pub fn new(origin: &str) -> Result<Self> {
        let builder = reqwest::Client::builder();
        // Browsers handle redirects themselves.
        #[cfg(not(target_arch = "wasm32"))]
        let builder = builder.redirect(reqwest::redirect::Policy::none());
        Self::with_client(origin, builder.build().map_err(transport)?)
    }

    /// Uses your own HTTP client, for example with a proxy or an authorization header.
    pub fn with_client(origin: &str, http: reqwest::Client) -> Result<Self> {
        let origin = base_url(origin, false)?;
        Ok(Self { http, origin })
    }

    async fn send(&self, request: reqwest::RequestBuilder) -> Result<(u16, Vec<u8>)> {
        let response = request.send().await.map_err(transport)?;
        let status = response.status().as_u16();
        // Browsers limit the memory of a page themselves.
        #[cfg(target_arch = "wasm32")]
        let body = response.bytes().await.map_err(transport)?.to_vec();
        #[cfg(not(target_arch = "wasm32"))]
        let body = {
            let (mut response, mut body) = (response, Vec::new());
            while let Some(chunk) = response.chunk().await.map_err(transport)? {
                body.extend_from_slice(&chunk);
                check_size(body.len())?;
            }
            body
        };
        Ok((status, body))
    }

    async fn post(&self, url: String, body: String) -> Result<(u16, Vec<u8>)> {
        self.send(self.http.post(url).header(JSON.0, JSON.1).body(body))
            .await
    }

    /// Checks that the service has the contract's rules, network and key, and derives the same
    /// wallet. Call it before funding a contract.
    pub async fn check(&self, contract: &Contract) -> Result<()> {
        let request = self.http.get(url(&self.origin, contract, "capabilities"));
        let (status, body) = self.send(request).await?;
        check_capabilities(contract, status, &body)?;
        let (status, body) = self
            .post(
                url(&self.origin, contract, "contract"),
                contract_body(contract),
            )
            .await?;
        check_contract(contract, status, &body)
    }

    /// Runs the policy locally, asks for the service's signatures and checks them.
    pub async fn cosign<S: CheckedSpend>(
        &self,
        contract: &Contract,
        spend: S,
        witnesses: &BTreeMap<usize, Vec<u8>>,
    ) -> Result<S> {
        let request = CosignRequest::new(contract, spend, witnesses)?;
        let url = format!("{}{}", self.origin, request.path());
        let (status, body) = self.post(url, request.body().to_owned()).await?;
        request.finish(status, &body)
    }
}

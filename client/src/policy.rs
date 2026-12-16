use std::fmt;

use simplicityhl::{
    Arguments, CompiledProgram, ResolvedType, TemplateAst, TemplateProgramWitness,
    UnresolvedValues, WitnessValues,
    ast::{BitcoinJetHinter, ElementsJetHinter, JetHinter},
};

use crate::{Chain, ContractSpec, Error, Result};

/// A `param::` or `witness::` name that a program declares, and its SimplicityHL type.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Declared {
    /// The name, without `param::` or `witness::`.
    pub name: String,
    /// The type, as it is written in SimplicityHL.
    #[serde(rename = "type")]
    pub ty: String,
}

/// A policy compiled with the stock SimplicityHL compiler and the chain's standard jets. With the
/// `plugins` feature, it can also use the custom jets of a loaded `JetPlugin`.
pub struct Policy {
    chain: Chain,
    compiled: CompiledProgram,
    program: Vec<u8>,
    witnesses: Vec<Declared>,
}

impl Policy {
    /// Compiles a program without parameters.
    pub fn compile(chain: Chain, source: &str) -> Result<Self> {
        Self::compile_with(chain, source, "{}")
    }

    /// Compiles a program with parameters (`param::NAME`) in `simc`'s `.args` format, such as
    /// `{"MAX_FEE": {"value": "2000", "type": "u64"}}`. Other arguments give another contract.
    pub fn compile_with(chain: Chain, source: &str, arguments: &str) -> Result<Self> {
        let template = template(chain, source)?;
        let declared = declared(template.parameters().iter());
        let arguments: Arguments = parse_values(arguments, &declared, "argument")?
            .resolve(template.parameters())
            .map_err(|error| Error::Compile(format!("invalid arguments: {error}")))?;
        let compiled = CompiledProgram::new(source, arguments, false, hinter(chain))
            .map_err(|error| Error::Compile(error.to_string()))?;
        Ok(Self {
            chain,
            program: compiled.commit().to_vec_without_witness(),
            witnesses: self::declared(compiled.witness_types().iter()),
            compiled,
        })
    }

    /// The parameters that a source file declares.
    pub fn parameters_of(chain: Chain, source: &str) -> Result<Vec<Declared>> {
        Ok(declared(template(chain, source)?.parameters().iter()))
    }

    /// The chain that the policy was compiled for.
    pub fn chain(&self) -> Chain {
        self.chain
    }

    /// The program without its witness.
    pub fn program(&self) -> &[u8] {
        &self.program
    }

    /// The program in the form that [`ContractSpec::program`] takes.
    pub fn program_base64(&self) -> String {
        crate::base64(&self.program)
    }

    /// The commitment of the program.
    pub fn cmr(&self) -> String {
        self.compiled.commit().cmr().to_string()
    }

    /// The `witness::NAME` values that a spend must supply.
    pub fn witnesses(&self) -> &[Declared] {
        &self.witnesses
    }

    /// Encodes witness values in `simc`'s `.wit` format. Use `{}` for a policy without any.
    pub fn witness(&self, json: &str) -> Result<Vec<u8>> {
        let values: WitnessValues = parse_values(json, &self.witnesses, "witness")?
            .resolve(self.compiled.witness_types())
            .map_err(|error| Error::Compile(format!("invalid witness values: {error}")))?;
        let (program, witness) = self
            .compiled
            .satisfy(values)
            .map_err(Error::Compile)?
            .redeem()
            .to_vec_with_witness();
        if program != self.program {
            return Err(Error::Compile("the witness changed the program".into()));
        }
        Ok(witness)
    }

    /// Whether this is the policy of `contract`.
    pub fn matches(&self, contract: &ContractSpec) -> bool {
        contract.network.chain() == self.chain && contract.program == self.program_base64()
    }
}

impl fmt::Debug for Policy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Policy")
            .field("chain", &self.chain)
            .field("cmr", &self.cmr())
            .field("witnesses", &self.witnesses)
            .finish_non_exhaustive()
    }
}

fn hinter(chain: Chain) -> Box<dyn JetHinter> {
    #[cfg(feature = "plugins")]
    if crate::JetPlugin::loaded(chain).is_some() {
        use crate::kernel::plugins::{BitcoinPlugin, LiquidPlugin};
        use simplicity_unchained_core::PluginHinter;
        return match chain {
            Chain::Bitcoin => Box::new(PluginHinter::<BitcoinPlugin>::default()),
            Chain::Liquid => Box::new(PluginHinter::<LiquidPlugin>::default()),
        };
    }
    match chain {
        Chain::Bitcoin => Box::new(BitcoinJetHinter),
        Chain::Liquid => Box::new(ElementsJetHinter),
    }
}

fn template(chain: Chain, source: &str) -> Result<TemplateAst> {
    TemplateAst::new(source, hinter(chain))
        .map_err(|diagnostics| Error::Compile(diagnostics.render_to_string()))
}

fn declared<'a>(
    pairs: impl Iterator<Item = (&'a TemplateProgramWitness, &'a ResolvedType)>,
) -> Vec<Declared> {
    let mut list: Vec<_> = pairs
        .map(|(name, ty)| Declared {
            name: name.as_str().to_owned(),
            ty: ty.to_string(),
        })
        .collect();
    list.sort_by(|a, b| a.name.cmp(&b.name));
    list
}

/// Parses value JSON and rejects undeclared names, which SimplicityHL would ignore.
fn parse_values(json: &str, declared: &[Declared], kind: &str) -> Result<UnresolvedValues> {
    let invalid = |error| Error::Compile(format!("invalid {kind} JSON: {error}"));
    let object: serde_json::Map<String, serde_json::Value> =
        serde_json::from_str(json).map_err(invalid)?;
    if let Some(name) = object
        .keys()
        .find(|name| !declared.iter().any(|known| known.name == **name))
    {
        let names: Vec<_> = declared
            .iter()
            .map(|known| format!("{}: {}", known.name, known.ty))
            .collect();
        return Err(Error::Compile(format!(
            "unknown {kind} '{name}'; the program declares [{}]",
            names.join(", ")
        )));
    }
    serde_json::from_str(json).map_err(invalid)
}

//! Runs policies on the stock Bit Machine.

use simplicity::{
    BitIter, BitMachine, Cmr, CommitNode, RedeemNode,
    bit_machine::ExecutionError,
    dag::{DagLike as _, InternalSharing},
    jet::{self, Jet, JetEnvironment},
    node::{ConstructNode, CoreConstructible as _, Inner, SimpleFinalizer},
    types,
};

use crate::{Chain, Error, MAX_COST_MILLIWEIGHT, Result};

/// The commitment of a program. Knows the chain's standard jets and those of the loaded plugin.
///
/// Fails if the program could never run within the limits, because its contract's coins would
/// be stuck until recovery.
///
/// Decoding an untrusted program can exhaust the stack or never finish.
pub fn program_cmr(chain: Chain, program: &[u8]) -> Result<Cmr> {
    #[cfg(feature = "plugins")]
    if crate::plugins::JetPlugin::loaded(chain).is_some() {
        return crate::plugins::program_cmr(chain, program);
    }
    match chain {
        Chain::Bitcoin => decode::<jet::Bitcoin>(program),
        Chain::Liquid => decode::<jet::Elements>(program),
    }
}

/// [`program_cmr`] for any set of jets.
pub(crate) fn decode<J: Jet>(program: &[u8]) -> Result<Cmr> {
    let program = CommitNode::decode::<_, J>(BitIter::from(program))
        .map_err(|error| Error::Program(error.to_string()))?;
    // Every bit of a witness costs something, so larger ones are over the limit anyway.
    let largest = program
        .as_ref()
        .post_order_iter::<InternalSharing>()
        .filter(|item| matches!(item.node.inner(), Inner::Witness(_)))
        .map(|item| item.node.arrow().target.bit_width())
        .max();
    if largest > Some(MAX_COST_MILLIWEIGHT as usize) {
        return Err(Error::Limit("a witness is too large".into()));
    }
    // The cost depends on the size of witnesses, but not on their values.
    let zeros = program
        .finalize(&mut SimpleFinalizer::new(std::iter::empty()))
        .map_err(|error| Error::Program(error.to_string()))?;
    check_limits(&zeros)?;
    Ok(program.cmr())
}

/// Returns the program's static cost in milliweight.
fn check_limits(program: &RedeemNode) -> Result<u32> {
    // `Cost` exposes its exact value only through `Display`.
    let cost: u32 = program
        .bounds()
        .cost
        .to_string()
        .parse()
        .map_err(|_| Error::Limit("program cost isn't bounded".into()))?;
    if cost > MAX_COST_MILLIWEIGHT {
        return Err(Error::Limit(format!(
            "cost {cost} exceeds {MAX_COST_MILLIWEIGHT} milliweight"
        )));
    }
    BitMachine::for_program(program).map_err(|error| Error::Limit(error.to_string()))?;
    Ok(cost)
}

/// One evaluation of a policy.
#[derive(Clone, Copy)]
pub(crate) struct Job<'a> {
    pub input: usize,
    pub program: &'a [u8],
    pub witness: &'a [u8],
    pub cmr: Cmr,
}

/// Runs the program for one input and returns its static cost in milliweight.
pub(crate) fn run<E: JetEnvironment>(job: Job, env: &E) -> Result<u32> {
    let program =
        RedeemNode::decode::<_, _, E::Jet>(BitIter::from(job.program), BitIter::from(job.witness))
            .map_err(|error| Error::Program(error.to_string()))?;
    if program.cmr() != job.cmr {
        return Err(Error::Program("program differs from the contract's".into()));
    }
    let cost = check_limits(&program)?;
    BitMachine::for_program(&program)
        .map_err(|error| Error::Limit(error.to_string()))?
        .exec(&program, env)
        .map_err(|error| match error {
            ExecutionError::LimitExceeded(limit) => Error::Limit(limit.to_string()),
            error => Error::Rejected {
                input: job.input,
                reason: error.to_string(),
            },
        })?;
    Ok(cost)
}

/// The value that a jet without arguments returns to the policy.
pub(crate) fn hash_jet<E: JetEnvironment>(jet: &dyn Jet, env: &E) -> [u8; 32] {
    let node = types::Context::with_context(|context| {
        std::sync::Arc::<ConstructNode>::jet(&context, jet)
            .finalize_types_non_program()
            .expect("a jet has concrete types")
    })
    .finalize(&mut SimpleFinalizer::new(std::iter::empty()))
    .expect("a jet has no witness");
    let value = BitMachine::for_program(&node)
        .expect("one jet is within the limits")
        .exec(&node, env)
        .expect("hash jets don't fail");
    let mut hash = [0; 32];
    for (index, bit) in value.iter_padded().enumerate() {
        hash[index / 8] |= u8::from(bit) << (7 - index % 8);
    }
    hash
}

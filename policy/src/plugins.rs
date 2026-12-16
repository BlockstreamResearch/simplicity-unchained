//! Custom jets from native plugins, behind the `plugins` feature.
//!
//! Once a process has loaded a plugin, every program of that chain is decoded and run with the
//! plugin's jets next to the standard ones. Programs that use standard jets only aren't
//! affected. A program's commitment covers the commitments of its custom jets, so contracts
//! don't need to name a plugin.
//!
//! A plugin is native code with all the rights of the process that loads it, so load only
//! plugins that you trust.

use std::path::Path;

use simplicity::{Cmr, jet};

use crate::{Chain, Error, Result, engine};

use simplicity_unchained_core::{
    BaseSet, LoadError, PluginEnv, PluginJet, PluginTrait, declare_plugin,
};

declare_plugin!(pub BitcoinPlugin: jet::Bitcoin);
declare_plugin!(pub LiquidPlugin: jet::Elements);

/// A plugin that this process has loaded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JetPlugin {
    chain: Chain,
}

impl JetPlugin {
    /// Loads the library at `path`, for the chain whose jets it extends. A process can load one
    /// plugin for each chain, and never unloads it.
    ///
    /// Give `sha256` to refuse a file with another hash.
    pub fn load(path: impl AsRef<Path>, sha256: Option<[u8; 32]>) -> Result<Self> {
        let path = path.as_ref();
        // The file says which chain's jets it extends, but a chain that already has a plugin
        // doesn't look at it.
        let (chain, result) = match LiquidPlugin::load(path, sha256) {
            Err(LoadError::BaseSet {
                found: BaseSet::Bitcoin,
                ..
            }) => (Chain::Bitcoin, BitcoinPlugin::load(path, sha256)),
            Err(LoadError::AlreadyLoaded) => match BitcoinPlugin::load(path, sha256) {
                Err(LoadError::BaseSet {
                    found: BaseSet::Elements,
                    ..
                }) => (Chain::Liquid, Err(LoadError::AlreadyLoaded)),
                result => (Chain::Bitcoin, result),
            },
            result => (Chain::Liquid, result),
        };
        result.map_err(|error| Error::Plugin(error.to_string()))?;
        Ok(Self::loaded(chain).expect("the plugin was just loaded"))
    }

    /// The plugin that this process has loaded for the chain.
    pub fn loaded(chain: Chain) -> Option<Self> {
        let plugin = match chain {
            Chain::Bitcoin => BitcoinPlugin::get(),
            Chain::Liquid => LiquidPlugin::get(),
        };
        plugin.map(|_| Self { chain })
    }

    pub fn chain(&self) -> Chain {
        self.chain
    }

    /// Names of the custom jets.
    pub fn jets(&self) -> Vec<&'static str> {
        match self.chain {
            Chain::Bitcoin => BitcoinPlugin::get(),
            Chain::Liquid => LiquidPlugin::get(),
        }
        .map(|plugin| plugin.custom_names().collect())
        .unwrap_or_default()
    }
}

pub(crate) fn program_cmr(chain: Chain, program: &[u8]) -> Result<Cmr> {
    match chain {
        Chain::Bitcoin => engine::decode::<PluginJet<BitcoinPlugin>>(program),
        Chain::Liquid => engine::decode::<PluginJet<LiquidPlugin>>(program),
    }
}

pub(crate) fn run_bitcoin(
    job: engine::Job,
    env: crate::bitcoin::Env,
    script: Vec<u8>,
) -> Result<u32> {
    engine::run(job, &PluginEnv::<BitcoinPlugin>::new(env, script))
}

pub(crate) fn run_liquid(
    job: engine::Job,
    env: crate::liquid::Env,
    script: Vec<u8>,
) -> Result<u32> {
    engine::run(job, &PluginEnv::<LiquidPlugin>::new(env, script))
}

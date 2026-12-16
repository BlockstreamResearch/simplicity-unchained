#![allow(dead_code)]

//! The test plugins, which Cargo builds next to the test binaries.

use std::{path::PathBuf, sync::OnceLock};

use simplicity_unchained_client::{Chain, JetPlugin};

pub fn path(chain: Chain) -> PathBuf {
    let name = format!(
        "{}native_jets_{chain}{}",
        std::env::consts::DLL_PREFIX,
        std::env::consts::DLL_SUFFIX
    );
    std::env::current_exe().unwrap().with_file_name(name)
}

/// Loads both plugins once, because tests share a process.
pub fn load(chain: Chain) -> JetPlugin {
    static PLUGINS: OnceLock<[JetPlugin; 2]> = OnceLock::new();
    let plugins = PLUGINS.get_or_init(|| {
        [Chain::Bitcoin, Chain::Liquid].map(|chain| JetPlugin::load(path(chain), None).unwrap())
    });
    plugins[usize::from(chain == Chain::Liquid)]
}

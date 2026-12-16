//! Custom jets loaded at runtime from native plugins.
//!
//! A plugin extends the standard Bitcoin or Elements jets with the jets that its
//! [`jet_plugin_abi::PluginDescriptor`] lists. [`declare_plugin!`] declares a handle for it.
//! [`PluginJet`] and [`PluginEnv`] then decode and run programs with both kinds of jets:
//! standard jets run in this process's own implementation, custom jets through the C ABI.

mod base;
#[cfg(feature = "compiler")]
mod compiler;
mod decode;
mod env;
mod jet;
mod loaded;
mod loader;
#[cfg(test)]
mod tests;
mod trampolines;

use std::fmt::Debug;
use std::hash::Hash;
use std::path::Path;
use std::sync::OnceLock;

#[cfg(feature = "compiler")]
pub use compiler::PluginHinter;
pub use env::{PluginBase, PluginEnv};
pub use jet::PluginJet;
pub use jet_plugin_abi::BaseSet;
pub use loaded::{LoadError, LoadedPlugin, MAX_CUSTOM_JETS};

/// A plugin handle declared with [`declare_plugin!`].
///
/// Each handle holds at most one plugin for the lifetime of the process; plugins are never
/// unloaded.
pub trait PluginTrait: Copy + Ord + Hash + Debug + Send + Sync + 'static {
    /// The base jet set the plugin extends.
    type Base: PluginBase;

    #[doc(hidden)]
    fn cell() -> &'static OnceLock<LoadedPlugin>;

    /// The loaded plugin, if any.
    fn get() -> Option<&'static LoadedPlugin> {
        Self::cell().get()
    }

    /// Loads the dynamic library at `path` into this handle.
    ///
    /// If `sha256` is given, the file must hash to it.
    fn load(path: impl AsRef<Path>, sha256: Option<[u8; 32]>) -> Result<(), LoadError> {
        if Self::get().is_some() {
            return Err(LoadError::AlreadyLoaded);
        }
        Self::cell()
            .set(loader::load::<Self::Base>(path.as_ref(), sha256)?)
            .map_err(|_| LoadError::AlreadyLoaded)
    }
}

/// Declares a plugin handle type extending the given base jet set.
///
/// ```ignore
/// declare_plugin!(pub Foo: Elements);
/// Foo::load("libfoo.so", None)?;
/// let program = CommitNode::decode::<_, PluginJet<Foo>>(bits)?;
/// ```
#[macro_export]
macro_rules! declare_plugin {
    ($vis:vis $name:ident : $base:ty) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
        $vis struct $name;

        impl $crate::PluginTrait for $name {
            type Base = $base;

            fn cell() -> &'static ::std::sync::OnceLock<$crate::LoadedPlugin> {
                static CELL: ::std::sync::OnceLock<$crate::LoadedPlugin> =
                    ::std::sync::OnceLock::new();
                &CELL
            }
        }
    };
}

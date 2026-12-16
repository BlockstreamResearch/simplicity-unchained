use simplicity::hashes::sha256;
use simplicity::jet::{Bitcoin, Elements, Jet};

use super::{LoadError, LoadedPlugin, PluginJet, PluginTrait};

/// `plugin_tests/native_jets/bitcoin`, which Cargo builds next to this test binary.
fn plugin_path() -> std::path::PathBuf {
    let exe = std::env::current_exe().unwrap();
    exe.with_file_name(format!(
        "{}native_jets_bitcoin{}",
        std::env::consts::DLL_PREFIX,
        std::env::consts::DLL_SUFFIX
    ))
}

#[test]
fn loads_a_library_for_its_own_jet_set() {
    crate::declare_plugin!(Plugin: Bitcoin);
    crate::declare_plugin!(Unused: Bitcoin);
    crate::declare_plugin!(Other: Elements);

    let path = plugin_path();
    let sha256 = sha256::Hash::hash(&std::fs::read(&path).unwrap()).to_byte_array();
    assert!(matches!(
        Unused::load(&path, Some([0; 32])),
        Err(LoadError::HashMismatch { .. })
    ));
    assert!(matches!(
        Unused::load(path.with_file_name("missing.so"), None),
        Err(LoadError::Io(_))
    ));
    assert!(matches!(
        Other::load(&path, None),
        Err(LoadError::BaseSet { .. })
    ));
    assert!(Unused::get().is_none() && Other::get().is_none());
    assert!(PluginJet::<Unused>::parse("divide").is_err());

    Plugin::load(&path, Some(sha256)).unwrap();
    assert!(matches!(
        Plugin::load(&path, None),
        Err(LoadError::AlreadyLoaded)
    ));
    for name in ["divide", "eq_16"] {
        let jet = PluginJet::<Plugin>::parse(name).unwrap();
        assert_eq!(jet.to_string(), name);
    }
}

#[test]
fn malformed_descriptors_are_refused() {
    use jet_plugin_abi::{
        ABI_VERSION, BaseSet, CFrameItem, CustomJetDesc, JetEnv, PluginDescriptor,
        SIMPLICITY_SYS_VERSION, utils::Bytes,
    };
    use simplicity::Cmr;

    unsafe extern "C" fn jet(_: *mut CFrameItem, _: CFrameItem, _: *const JetEnv) -> bool {
        true
    }
    let valid = CustomJetDesc {
        name: Bytes::new(b"custom"),
        cmr: [0x77; 32],
        source_ty: Bytes::new(b"1"),
        target_ty: Bytes::new(b"1"),
        cost_milliweight: 1,
        code: 0b1111_1111,
        code_len: 8,
        func: Some(jet),
    };
    let load = |jet: CustomJetDesc| {
        let descriptor = PluginDescriptor {
            abi_version: ABI_VERSION,
            simplicity_sys_version: Bytes::new(SIMPLICITY_SYS_VERSION.as_bytes()),
            base_set: BaseSet::Bitcoin as u32,
            jets: &jet,
            jets_len: 1,
        };
        // SAFETY: every pointer is null or valid for its length.
        unsafe { LoadedPlugin::from_descriptor::<Bitcoin>(&descriptor) }
            .map(|_| ())
            .map_err(|error| error.to_string())
    };
    load(valid).unwrap();
    let null = Bytes {
        ptr: std::ptr::null(),
        len: 4,
    };
    for (jet, expected) in [
        (
            CustomJetDesc {
                name: null,
                ..valid
            },
            "invalid name",
        ),
        (
            CustomJetDesc {
                source_ty: null,
                ..valid
            },
            "invalid type",
        ),
        (
            CustomJetDesc {
                name: Bytes::new(b"8ball"),
                ..valid
            },
            "invalid name",
        ),
        (
            CustomJetDesc {
                cmr: Cmr::unit().to_byte_array(),
                ..valid
            },
            "already used by `unit`",
        ),
    ] {
        let error = load(jet).unwrap_err();
        assert!(error.contains(expected), "{expected}: {error}");
    }
}

//! Lets the SimplicityHL compiler use a plugin's jets as `jet::name`.

use simplicity::jet::Jet;
use simplicity::jet::type_name::TypeName;
use simplicityhl::ast::JetHinter;
use simplicityhl::jet::{self, JetHL, SourceJetClassification, TargetJetClassification};
use simplicityhl::types::{AliasedType, TypeConstructible, UIntType};

use super::jet::{Kind, PluginJet};
use super::{PluginTrait, loaded::CustomJet};

impl<S: PluginTrait> JetHL for PluginJet<S>
where
    S::Base: JetHL,
{
    fn source_jet_classification(&self) -> SourceJetClassification {
        match self.kind() {
            Kind::Base(jet) => jet.source_jet_classification(),
            Kind::Custom(jet) => SourceJetClassification::Custom(arguments(jet)),
        }
    }

    fn target_jet_classification(&self) -> TargetJetClassification {
        match self.kind() {
            Kind::Base(jet) => jet.target_jet_classification(),
            Kind::Custom(jet) => TargetJetClassification::Custom(to_aliased(&jet.target_ty)),
        }
    }

    fn is_disabled(&self) -> bool {
        match self.kind() {
            Kind::Base(jet) => jet.is_disabled(),
            Kind::Custom(_) => false,
        }
    }

    fn clone_box(&self) -> Box<dyn JetHL> {
        Box::new(*self)
    }

    fn as_jet(&self) -> &dyn Jet {
        self
    }
}

/// The arguments of a custom jet: none for `1`, two for a product, otherwise one.
fn arguments(jet: &CustomJet) -> Vec<AliasedType> {
    let source = jet.source_ty.0;
    match source[0] {
        b'1' => vec![],
        b'*' => {
            let left = operand_len(&source[1..]);
            vec![parse(&source[1..1 + left]), parse(&source[1 + left..])]
        }
        _ => vec![parse(source)],
    }
}

fn to_aliased(ty: &TypeName) -> AliasedType {
    parse(ty.0)
}

/// Length of the first complete type in prefix notation.
fn operand_len(ty: &[u8]) -> usize {
    let mut missing = 1;
    for (index, c) in ty.iter().enumerate() {
        match c {
            b'*' | b'+' => missing += 1,
            _ => missing -= 1,
        }
        if missing == 0 {
            return index + 1;
        }
    }
    unreachable!("types are validated when the plugin is loaded")
}

/// Converts a validated type. Two-valued types become `bool`, and `1 + T` becomes `Option<T>`.
fn parse(ty: &[u8]) -> AliasedType {
    let integer = |ty: UIntType| AliasedType::from(ty);
    match ty[0] {
        b'1' => AliasedType::unit(),
        b'2' => jet::bool(),
        b'c' => integer(UIntType::U8),
        b's' => integer(UIntType::U16),
        b'i' => integer(UIntType::U32),
        b'l' => integer(UIntType::U64),
        b'h' => integer(UIntType::U256),
        kind => {
            let left = operand_len(&ty[1..]);
            let (first, second) = (&ty[1..1 + left], &ty[1 + left..]);
            match (kind, first) {
                (b'*', _) => jet::tuple([parse(first), parse(second)]),
                (_, b"1") => jet::option(parse(second)),
                _ => jet::either(parse(first), parse(second)),
            }
        }
    }
}

/// Resolves jet names to the jets of plugin `S`, which must be loaded.
#[derive(Clone, Copy, Debug)]
pub struct PluginHinter<S>(std::marker::PhantomData<fn() -> S>);

impl<S> Default for PluginHinter<S> {
    fn default() -> Self {
        Self(std::marker::PhantomData)
    }
}

impl<S: PluginTrait> JetHinter for PluginHinter<S>
where
    S::Base: JetHL,
{
    fn parse_jet(&self, name: &str) -> Option<Box<dyn JetHL>> {
        let jet = PluginJet::<S>::parse(name).ok()?;
        Some(Box::new(jet))
    }

    fn construct_verify(&self) -> Box<dyn JetHL> {
        self.parse_jet("verify").expect("a base jet")
    }

    fn conjure(&self, jet: &dyn Jet) -> Option<Box<dyn JetHL>> {
        jet.as_any()
            .downcast_ref::<PluginJet<S>>()
            .map(|jet| Box::new(*jet) as Box<dyn JetHL>)
    }

    fn clone_box(&self) -> Box<dyn JetHinter> {
        Box::new(Self::default())
    }

    fn construct_sha_256_ctx_8_init(&self) -> Option<Box<dyn JetHL>> {
        self.parse_jet("sha_256_ctx_8_init")
    }

    fn construct_sha_256_ctx_8_add_1(&self) -> Option<Box<dyn JetHL>> {
        self.parse_jet("sha_256_ctx_8_add_1")
    }

    fn construct_sha_256_ctx_8_add_2(&self) -> Option<Box<dyn JetHL>> {
        self.parse_jet("sha_256_ctx_8_add_2")
    }

    fn construct_sha_256_ctx_8_add_4(&self) -> Option<Box<dyn JetHL>> {
        self.parse_jet("sha_256_ctx_8_add_4")
    }

    fn construct_sha_256_ctx_8_add_8(&self) -> Option<Box<dyn JetHL>> {
        self.parse_jet("sha_256_ctx_8_add_8")
    }

    fn construct_sha_256_ctx_8_add_16(&self) -> Option<Box<dyn JetHL>> {
        self.parse_jet("sha_256_ctx_8_add_16")
    }

    fn construct_sha_256_ctx_8_add_32(&self) -> Option<Box<dyn JetHL>> {
        self.parse_jet("sha_256_ctx_8_add_32")
    }

    fn construct_sha_256_ctx_8_finalize(&self) -> Option<Box<dyn JetHL>> {
        self.parse_jet("sha_256_ctx_8_finalize")
    }
}

//! The demo credential schema, owned by the Authority and published to
//! Provers and Verifiers via `IssuerPublicParams`.

use zk_core::{AttributeFieldMeta, CredentialSchema};

/// Holder-supplied fields in schema order. The Authority appends the
/// `device_pk` slot itself at issuance (NFR-2).
pub fn demo_schema() -> CredentialSchema {
    let field = |name: &str, range_provable: bool| AttributeFieldMeta {
        name: name.into(),
        range_provable,
    };
    CredentialSchema {
        fields: vec![
            field("dob", true),
            field("name", false),
            field("citizenship", false),
            field("income", true),
            field("device_pk", false),
        ],
    }
}

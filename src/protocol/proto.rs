pub mod identity {
    #[allow(
        clippy::needless_lifetimes,
        clippy::too_many_lines,
        clippy::match_single_binding,
        clippy::elidable_lifetime_names,
        clippy::similar_names,
        clippy::useless_borrows_in_formatting,
        clippy::double_must_use,
        mismatched_lifetime_syntaxes
    )]
    pub mod v1 {
        include!("generated/hearth.identity.v1.rs");
        include!("generated/hearth.identity.v1.serde.rs");
    }
}

pub mod rbac {
    #[allow(
        clippy::needless_lifetimes,
        clippy::too_many_lines,
        clippy::match_single_binding,
        clippy::elidable_lifetime_names,
        clippy::similar_names,
        clippy::useless_borrows_in_formatting,
        clippy::double_must_use,
        mismatched_lifetime_syntaxes
    )]
    pub mod v1 {
        include!("generated/hearth.rbac.v1.rs");
        include!("generated/hearth.rbac.v1.serde.rs");
    }
}

pub mod events {
    #[allow(
        clippy::needless_lifetimes,
        clippy::too_many_lines,
        clippy::match_single_binding,
        clippy::elidable_lifetime_names,
        clippy::similar_names,
        clippy::useless_borrows_in_formatting,
        clippy::double_must_use,
        mismatched_lifetime_syntaxes
    )]
    pub mod v1 {
        include!("generated/hearth.events.v1.rs");
        include!("generated/hearth.events.v1.serde.rs");
    }
}

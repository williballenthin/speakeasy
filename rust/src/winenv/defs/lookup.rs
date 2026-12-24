//! Decode Windows constants to their SDK names.
//!
//! The signature database decodes its enums with the same rules, so one value gets the same name in the handler
//! text and in the signature rendering.

/// The members of an enum or of a flags set, in the order of declaration.
#[derive(Debug)]
pub struct EnumTable {
    pub members: &'static [(&'static str, u32)],
    pub flags: bool,
}

/// Declare enums and flags sets of `u32` constants.
///
/// Each one is a module with the constants, and a `TABLE` with their names for `decode` and `decode_flags`.
macro_rules! constants {
    ($(
        $(#[$meta:meta])*
        pub $kind:ident $name:ident {
            $($member:ident = $value:literal),* $(,)?
        }
    )*) => {$(
        $(#[$meta])*
        pub mod $name {
            $(pub const $member: u32 = $value;)*

            pub static TABLE: $crate::winenv::defs::lookup::EnumTable = $crate::winenv::defs::lookup::EnumTable {
                members: &[$((stringify!($member), $member)),*],
                flags: $crate::winenv::defs::lookup::constants!(@is_flags $kind),
            };
        }
    )*};
    (@is_flags enum) => { false };
    (@is_flags flags) => { true };
}
pub(crate) use constants;

/// Get the names of the members that make up `value`.
///
/// An exact match gives the first member with the value, so an alias declared later does not replace the primary
/// name. Otherwise a flags set gives the members that fit, widest first, so a composite name such as
/// `FILE_GENERIC_READ` takes precedence over its single bits. The bits that no member has come last, as hex. A value
/// that is not a member of an enum, and a 0 that is not a member of a flags set, give only the hex.
pub fn get_value_names<'a>(
    members: impl IntoIterator<Item = (&'a str, u64)>,
    value: u64,
    flags: bool,
) -> Vec<String> {
    let mut members: Vec<(&str, u64)> = members.into_iter().collect();
    if let Some((name, _)) = members.iter().find(|(_, member)| *member == value) {
        return vec![name.to_string()];
    }
    if !flags || value == 0 {
        return vec![format!("{value:#x}")];
    }
    let mut remaining = value;
    let mut names = Vec::new();
    // High bits first among equally wide members. The sort is stable, so the primary name of an alias comes first.
    members.sort_by_key(|(_, member)| std::cmp::Reverse((member.count_ones(), *member)));
    for (name, member) in members {
        if member != 0 && remaining & member == member {
            names.push(name.to_string());
            remaining &= !member;
            if remaining == 0 {
                break;
            }
        }
    }
    if remaining != 0 || names.is_empty() {
        names.push(format!("{remaining:#x}"));
    }
    names
}

/// Get the names of the members of `table` that make up `value`.
pub fn decode_flags(table: &EnumTable, value: u64) -> Vec<String> {
    get_value_names(
        table.members.iter().map(|(name, member)| (*name, u64::from(*member))),
        value,
        table.flags,
    )
}

/// Get the name of `value` in `table`. A flags value gives its names joined with `|`.
pub fn decode(table: &EnumTable, value: u64) -> String {
    decode_flags(table, value).join("|")
}

/// Get the value of `key` in a constant table of keys and values.
pub fn get_value<K: PartialEq, V: Copy>(table: &[(K, V)], key: K) -> Option<V> {
    table.iter().find(|(entry, _)| *entry == key).map(|(_, value)| *value)
}

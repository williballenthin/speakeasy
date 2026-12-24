use crate::{emu_struct, winenv::defs::enums::HKEY};

pub const REG_CREATED_NEW_KEY: u32 = 1;
pub const REG_OPENED_EXISTING_KEY: u32 = 2;

pub const RTL_REGISTRY_ABSOLUTE: u32 = 0;
pub const RTL_REGISTRY_SERVICES: u32 = 1;
pub const RTL_REGISTRY_CONTROL: u32 = 2;
pub const RTL_REGISTRY_WINDOWS_NT: u32 = 3;
pub const RTL_REGISTRY_DEVICEMAP: u32 = 4;
pub const RTL_REGISTRY_USER: u32 = 5;
pub const RTL_REGISTRY_MAXIMUM: u32 = 6;

pub mod KEY_VALUE_INFORMATION_CLASS {
    pub const KeyValueBasicInformation: u32 = 0x00;
    pub const KeyValueFullInformation: u32 = 0x01;
    pub const KeyValuePartialInformation: u32 = 0x02;
    pub const KeyValueFullInformationAlign64: u32 = 0x03;
    pub const KeyValuePartialInformationAlign64: u32 = 0x04;
    pub const KeyValueLayerInformation: u32 = 0x05;
    pub const MaxKeyValueInfoClass: u32 = 0x06;
}

emu_struct! {
    pub struct KEY_VALUE_PARTIAL_INFORMATION {
        TitleIndex: u32,
        Type: u32,
        DataLength: u32,
        // Data[1]
    }

    pub struct KEY_VALUE_PARTIAL_INFORMATION_ALIGN64 {
        Type: u32,
        DataLength: u32,
        // Data[1]
    }

    pub struct KEY_VALUE_BASIC_INFORMATION {
        TitleIndex: u32,
        Type: u32,
        NameLength: u32,
        // Name[1]
    }

    pub struct KEY_VALUE_FULL_INFORMATION {
        TitleIndex: u32,
        Type: u32,
        DataOffset: u32,
        DataLength: u32,
        NameLength: u32,
    }
}

/// Map a predefined key that x64 code passes sign-extended to its 32-bit value.
///
/// For example, `0xFFFFFFFF80000002` for `HKEY_LOCAL_MACHINE` becomes `0x80000002`.
pub fn normalize_hkey(hkey: u64) -> u64 {
    let low = hkey & 0xffff_ffff;
    if hkey >> 32 == 0xffff_ffff && (0x8000_0000..=0x8000_0007).contains(&low) { low } else { hkey }
}

/// Get the name of a predefined key, or `None` for another key.
pub fn get_hkey_type(hkey: u64) -> Option<&'static str> {
    let hkey = normalize_hkey(hkey);
    HKEY::TABLE.members.iter().find(|(_, key)| u64::from(*key) == hkey).map(|(name, _)| *name)
}

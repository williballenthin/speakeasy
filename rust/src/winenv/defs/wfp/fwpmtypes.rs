use crate::{emu_struct, emu_struct::Ptr, emu_union};

emu_struct! {
    pub struct GUID {
        Data1: u32,
        Data2: u16,
        Data3: u16,
        Data4: [u8; 8],
    }

    pub struct FWPM_DISPLAY_DATA0 {
        name: Ptr,
        description: Ptr,
    }

    pub struct FWP_VALUE0 {
        r#type: u32,
        data: Ptr,
    }

    pub struct FWP_BYTE_BLOB {
        size: u32,
        data: Ptr,
    }

    pub struct FWPM_SUBLAYER0 {
        subLayerKey: GUID,
        displayData: FWPM_DISPLAY_DATA0,
        flags: u32,
        providerKey: Ptr,
        providerData: FWP_BYTE_BLOB,
        weight: u16,
    }

    pub struct FWPS_CALLOUT1 {
        calloutKey: GUID,
        flags: u32,
        classifyFn: Ptr,
        notifyFn: Ptr,
        flowDeleteFn: Ptr,
    }

    pub struct FWPM_CALLOUT0 {
        calloutKey: GUID,
        displayData: FWPM_DISPLAY_DATA0,
        flags: u32,
        providerKey: Ptr,
        providerData: FWP_BYTE_BLOB,
        applicableLayer: GUID,
        calloutId: u32,
    }

    pub struct FWPM_FILTER_CONDITION0 {
        fieldKey: GUID,
        matchType: u32,
        conditionValue: FWP_VALUE0,
    }

    pub struct FWPM_ACTION0 {
        r#type: u32,
        filterType: GUID,
    }
}

emu_union! {
    pub union FWPM_FILTER0_CONTEXT {
        rawContext / get_raw_context / set_raw_context: u64,
        providerContextKey / get_provider_context_key / set_provider_context_key: GUID,
    }
}

emu_struct! {
    pub struct FWPM_FILTER0 {
        filterKey: GUID,
        displayData: FWPM_DISPLAY_DATA0,
        flags: u32,
        providerKey: Ptr,
        providerData: FWP_BYTE_BLOB,
        layerKey: GUID,
        subLayerKey: GUID,
        weight: FWP_VALUE0,
        numFilterConditions: u32,
        filterCondition: Ptr,
        action: FWPM_ACTION0,
        Anonymous: FWPM_FILTER0_CONTEXT,
        reserved: Ptr,
        filterId: u64,
        effectiveWeight: FWP_VALUE0,
    }
}

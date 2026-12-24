use crate::{
    emu_struct,
    emu_struct::{Array, Ptr},
    emu_union,
};

emu_struct! {
    pub struct KSYSTEM_TIME {
        LowPart: u32,
        High1Time: u32,
        High2Time: u32,
    }

    pub struct TIME_FIELDS {
        Year: u16,
        Month: u16,
        Day: u16,
        Hour: u16,
        Minute: u16,
        Second: u16,
        Milliseconds: u16,
        Weekday: u16,
    }

    /// KeServiceDescriptorTable.
    pub struct SSDT {
        pServiceTable: Ptr,
        pCounterTable: Ptr,
        NumberOfServices: u32,
        pArgumentTable: Ptr,
    }

    pub struct UNICODE_STRING {
        Length: u16,
        MaximumLength: u16,
        Buffer: Ptr,
    }

    pub struct DeviceIoControl {
        OutputBufferLength: u32,
        // ULONG POINTER_ALIGNMENT, so each takes a pointer-sized slot
        InputBufferLength: Ptr,
        IoControlCode: Ptr,
        Type3InputBuffer: Ptr,
    }

    pub struct IO_PARAMETERS_OTHERS {
        Argument1: Ptr,
        Argument2: Ptr,
        Argument3: Ptr,
        Argument4: Ptr,
    }

    pub struct STRING {
        Length: u16,
        MaximumLength: u16,
        Buffer: Ptr,
    }

    pub struct SYSTEM_MODULE {
        Reserved: [Ptr; 2],
        Base: Ptr,
        Size: u32,
        Flags: u32,
        Index: u16,
        Unknown: u16,
        LoadCount: u16,
        ModuleNameOffset: u16,
        ImageName: [u8; 256],
    }

    pub struct SYSTEM_BASIC_INFORMATION {
        Reserved: u32,
        TimerResolution: u32,
        PageSize: u32,
        NumberOfPhysicalPages: u32,
        LowestPhysicalPageNumber: u32,
        HighestPhysicalPageNumber: u32,
        AllocationGranularity: u32,
        MinimumUserModeAddress: Ptr,
        MaximumUserModeAddress: Ptr,
        ActiveProcessorsAffinityMask: Ptr,
        NumberOfProcessors: u8,
    }

    pub struct SYSTEM_TIMEOFDAY_INFORMATION {
        BootTime: u64,
        CurrentTime: u64,
        TimeZoneBias: u64,
        TimeZoneId: u32,
        Reserved: u32,
        BootTimeBias: u64,
        SleepTimeBias: u64,
    }

    pub struct SYSTEM_PROCESS_INFORMATION {
        NextEntryOffset: u32,
        NumberOfThreads: u32,
        Reserved1: [u8; 48],
        ImageName: UNICODE_STRING,
        BasePriority: u32,
        UniqueProcessId: Ptr,
        InheritedFromUniqueProcessId: Ptr,
        HandleCount: u32,
        SessionId: u32,
        UniqueProcessKey: Ptr,
        PeakVirtualSize: Ptr,
        VirtualSize: Ptr,
        PageFaultCount: u32,

        PeakWorkingSetSize: Ptr,
        WorkingSetSize: Ptr,
        QuotaPeakPagedPoolUsage: Ptr,
        QuotaPagedPoolUsage: Ptr,
        QuotaPeakNonPagedPoolUsage: Ptr,
        QuotaNonPagedPoolUsage: Ptr,
        PagefileUsage: Ptr,

        PeakPagefileUsage: Ptr,
        PrivatePageCount: Ptr,
        Reserved7: [LARGE_INTEGER; 6],
    }

    pub struct SYSTEM_THREAD_INFORMATION {
        Reserved1: [LARGE_INTEGER; 3],
        Reserved2: u32,
        StartAddress: Ptr,
        ClientId: CLIENT_ID,
        Priority: u32,
        BasePriority: u32,
        ContextSwitches: u32,
        ThreadState: u32,
        WaitReason: u32,
    }

    pub struct CLIENT_ID {
        UniqueProcess: Ptr,
        UniqueThread: Ptr,
    }

    pub struct MDL {
        Next: Ptr,
        Size: u16,
        MdlFlags: u16,
        Process: Ptr,
        MappedSystemVa: Ptr,
        StartVa: Ptr,
        ByteCount: u32,
        ByteOffset: u32,
    }

    pub struct KIDTENTRY {
        OffsetLow: u16,
        Selector: u16,
        Base: u32,
    }

    pub struct KIDTENTRY64 {
        OffsetLow: u16,
        Selector: u16,
        Reserved0: u16,
        OffsetMiddle: u16,
        OffsetHigh: u32,
        Reserved1: u32,
    }

    /// An opaque 4096-byte ETHREAD.
    ///
    /// The layout of ETHREAD changes with each Windows build, so speakeasy declares no fields.
    /// objman.Thread fills the bytes with 0xFF.
    pub struct ETHREAD {
        Data: [u8; 4096],
    }

    /// An opaque 4096-byte EPROCESS.
    ///
    /// The layout of EPROCESS changes with each Windows build, so speakeasy declares no fields. objman.Process
    /// writes only ActiveProcessLinks, as an empty LIST_ENTRY that points to itself. Its offset is 0x88 on x86, as
    /// in Windows XP, and 0x188 on x64, as in Windows 7.
    pub struct EPROCESS {
        Data: [u8; 4096],
    }

    pub struct DISPATCHER_HEADER {
        Type: u8,
        Signalling: u8,
        Size: u8,
        Reserved1: u8,
        SignalState: i32,
        WaitListHead: LIST_ENTRY,
    }

    pub struct KEVENT {
        Header: DISPATCHER_HEADER,
    }

    pub struct KMUTANT {
        Header: DISPATCHER_HEADER,
        MutantListEntry: LIST_ENTRY,
        OwnerThread: Ptr,
        MutantFlags: u8,
        ApcDisable: u8,
    }

    pub struct KSEMAPHORE {
        Header: DISPATCHER_HEADER,
        Limit: i32,
    }

    pub struct RTL_OSVERSIONINFOW {
        dwOSVersionInfoSize: u32,
        dwMajorVersion: u32,
        dwMinorVersion: u32,
        dwBuildNumber: u32,
        dwPlatformId: u32,
        szCSDVersion: [u8; 256],
    }

    pub struct RTL_OSVERSIONINFOEXW {
        dwOSVersionInfoSize: u32,
        dwMajorVersion: u32,
        dwMinorVersion: u32,
        dwBuildNumber: u32,
        dwPlatformId: u32,
        szCSDVersion: [u8; 256],
        wServicePackMajor: u16,
        wServicePackMinor: u16,
        wSuiteMask: u16,
        wProductType: u8,
        wReserved: u8,
    }

    pub struct IDT {
        Limit: u16,
        Descriptors: Ptr,
    }

    pub struct KAPC {
        Type: u8,
        SpareByte0: u8,
        Size: u8,
        SpareByte1: u8,
        SpareLong0: u32,
        Thread: Ptr,
        ApcListEntry: LIST_ENTRY,
        KernelRoutine: Ptr,
        RundownRoutine: Ptr,
        NormalRoutine: Ptr,
        NormalContext: Ptr,
        SystemArgument1: Ptr,
        SystemArgument2: Ptr,
        ApcStateIndex: u8,
        ApcMode: u8,
        Inserted: u8,
    }

    pub struct OBJECT_ATTRIBUTES {
        Length: u32,
        RootDirectory: Ptr,
        ObjectName: Ptr,
        Attributes: u32,
        SecurityDescriptor: Ptr,
        SecurityQualityOfService: Ptr,
    }

    pub struct FILE_STANDARD_INFORMATION {
        AllocationSize: LARGE_INTEGER,
        EndOfFile: LARGE_INTEGER,
        NumberOfLinks: u32,
        DeletePending: u8,
        Directory: u8,
    }

    /// The 256 entries of the interrupt descriptor table. `Table` is empty on x64, `Table64` is empty on x86.
    pub struct DESCRIPTOR_TABLE for ptr_size {
        Table: Array<KIDTENTRY> = if ptr_size == 4 { 256 } else { 0 },
        Table64: Array<KIDTENTRY64> = if ptr_size == 4 { 0 } else { 256 },
    }

    pub struct DRIVER_OBJECT {
        Type: u16,
        Size: u16,
        DeviceObject: Ptr,
        Flags: u32,
        DriverStart: Ptr,
        DriverSize: u32,
        DriverSection: Ptr,
        DriverExtension: Ptr,
        DriverName: UNICODE_STRING,
        HardwareDatabase: Ptr,
        FastIoDispatch: Ptr,
        DriverInit: Ptr,
        DriverStartIo: Ptr,
        DriverUnload: Ptr,
        MajorFunction: [Ptr; 28],
    }

    pub struct KDEVICE_QUEUE {
        Type: u16,
        Size: u16,
        DeviceListHead: LIST_ENTRY,
        Lock: Ptr,
        Busy: u8,
    }

    pub struct KDPC {
        Type: u8,
        Importance: u8,
        Number: u16,
        DpcListEntry: LIST_ENTRY,
        DeferredRoutine: Ptr,
        DeferredContext: Ptr,
        SystemArgument1: Ptr,
        SystemArgument2: Ptr,
        DpcData: Ptr,
    }

    pub struct WAIT_CONTEXT_BLOCK {
        WaitQueueEntry: KDEVICE_QUEUE_ENTRY,
        DeviceRoutine: Ptr,
        DeviceContext: Ptr,
        NumberOfMapRegisters: u32,
        DeviceObject: Ptr,
        CurrentIrp: Ptr,
        BufferChainingDpc: Ptr,
    }
}

emu_union! {
    pub union DEVICE_OBJECT_QUEUE {
        ListEntry / get_list_entry / set_list_entry: LIST_ENTRY,
        Wcb / get_wcb / set_wcb: WAIT_CONTEXT_BLOCK,
    }
}

emu_struct! {
    pub struct DEVICE_OBJECT for ptr_size {
        Type: u16,
        Size: u16,
        ReferenceCount: u32,
        DriverObject: Ptr,
        NextDevice: Ptr,
        AttachedDevice: Ptr,
        CurrentIrp: Ptr,
        Timer: Ptr,
        Flags: u32,
        Characteristics: u32,
        Vpb: Ptr,
        DeviceExtension: Ptr,
        DeviceType: u32,
        StackSize: u8,
        Queue: DEVICE_OBJECT_QUEUE,
        AlignmentRequirement: u32,
        DeviceQueue: KDEVICE_QUEUE,
        Dpc: KDPC,
        ActiveThreadCount: u32,
        SecurityDescriptor: Ptr,
        DeviceLock: KEVENT,
        SectorSize: u16,
        Spare1: u16,
        DeviceObjectExtension: Ptr,
        Reserved: Ptr,
        // DECLSPEC_ALIGN(MEMORY_ALLOCATION_ALIGNMENT) rounds the size up to 16 bytes on x64
        Padding: Array<u8> = if ptr_size == 8 { 8 } else { 0 },
    }

    pub struct FILE_OBJECT {
        Type: u16,
        Size: u16,
        DeviceObject: Ptr,
        Vpb: Ptr,
        FsContext: Ptr,
        FsContext2: Ptr,
        SectionObjectPointer: Ptr,
        PrivateCacheMap: Ptr,
        FinalStatus: u32,
        RelatedFileObject: Ptr,
        LockOperation: u8,
        DeletePending: u8,
        ReadAccess: u8,
        WriteAccess: u8,
        DeleteAccess: u8,
        SharedRead: u8,
        SharedWrite: u8,
        SharedDelete: u8,
        Flags: u32,
        FileName: UNICODE_STRING,
        CurrentByteOffset: LARGE_INTEGER,
        Waiters: u32,
        Busy: u32,
        LastLock: Ptr,
        Lock: KEVENT,
        Event: KEVENT,
        CompletionContext: Ptr,
        IrpListLock: Ptr,
        IrpList: LIST_ENTRY,
        FileObjectExtension: Ptr,
    }
}

emu_union! {
    pub union IO_PARAMETERS {
        DeviceIoControl / get_device_io_control / set_device_io_control: DeviceIoControl,
        Others / get_others / set_others: IO_PARAMETERS_OTHERS,
    }
}

emu_struct! {
    pub struct IO_STACK_LOCATION {
        MajorFunction: u8,
        MinorFunction: u8,
        Flags: u8,
        Control: u8,
        Parameters: IO_PARAMETERS,
        DeviceObject: Ptr,
        FileObject: Ptr,
        CompletionRoutine: Ptr,
        Context: Ptr,
    }

    pub struct IRP_OVERLAY {
        UserApcRoutine: Ptr,
        UserApcContext: Ptr,
    }

    pub struct IRP {
        Type: u16,
        Size: u16,
        MdlAddress: Ptr,
        Flags: u32,
        AssociatedIrp: Ptr,
        ThreadListEntry: LIST_ENTRY,
        IoStatus: IO_STATUS_BLOCK,
        RequestorMode: u8,
        PendingReturned: u8,
        StackCount: u8,
        CurrentLocation: u8,
        Cancel: u8,
        CancelIrql: u8,
        ApcEnvironment: u8,
        AllocationFlags: u8,
        UserIosb: Ptr,
        UserEvent: Ptr,
        Overlay: IRP_OVERLAY,
        CancelRoutine: Ptr,
        UserBuffer: Ptr,
        Tail: IRP_TAIL,
    }

    pub struct IO_STATUS_BLOCK {
        Status: Ptr,
        Information: Ptr,
    }

    pub struct KDEVICE_QUEUE_ENTRY {
        DeviceListEntry: LIST_ENTRY,
        SortKey: u32,
        Inserted: u8,
    }
}

emu_union! {
    pub union TAIL_OVERLAY_QUEUE {
        DeviceQueueEntry / get_device_queue_entry / set_device_queue_entry: KDEVICE_QUEUE_ENTRY,
        DriverContext / get_driver_context / set_driver_context: [Ptr; 4],
    }
}

emu_struct! {
    pub struct TAIL_OVERLAY {
        Anonymous: TAIL_OVERLAY_QUEUE,
        Thread: Ptr,
        AuxiliaryBuffer: Ptr,
        ListEntry: LIST_ENTRY,
        CurrentStackLocation: Ptr,
        OriginalFileObject: Ptr,
    }
}

emu_union! {
    pub union IRP_TAIL {
        Overlay / get_overlay / set_overlay: TAIL_OVERLAY,
        Apc / get_apc / set_apc: KAPC,
        CompletionKey / get_completion_key / set_completion_key: Ptr,
    }
}

emu_struct! {
    pub struct LIST_ENTRY {
        Flink: Ptr,
        Blink: Ptr,
    }

    pub struct NT_TIB {
        ExceptionList: Ptr,
        StackBase: Ptr,
        StackLimit: Ptr,
        Reserved1: Ptr,
        Reserved2: Ptr,
        Reserved3: Ptr,
        Self_: Ptr,
    }
}

pub const TLS_MINIMUM_AVAILABLE: usize = 64;
pub const TLS_EXPANSION_SLOTS: usize = 1024;

emu_struct! {
    pub struct TEB for ptr_size {
        NtTib: NT_TIB,
        EnvironmentPointer: Ptr,
        ClientId: CLIENT_ID,
        ActiveRpcHandle: Ptr,
        ThreadLocalStoragePointer: Ptr,
        ProcessEnvironmentBlock: Ptr,
        LastErrorValue: u32,
        CountOfOwnedCriticalSections: u32,
        CsrClientThread: Ptr,
        Win32ThreadInfo: Ptr,
        User32Reserved: [u32; 26],
        UserReserved: [u32; 5],
        WOW32Reserved: Ptr,
        CurrentLocale: u32,
        Reserved: Array<u8> = if ptr_size == 8 { 0x1480 - 0x10c } else { 0xe10 - 0xc8 },
        TlsSlots: [Ptr; TLS_MINIMUM_AVAILABLE],
    }

    pub struct PEB for ptr_size {
        InheritedAddressSpace: u8,
        ReadImageFileExecOptions: u8,
        BeingDebugged: u8,
        BitField: u8,
        Mutant: Ptr,
        ImageBaseAddress: Ptr,
        Ldr: Ptr,
        ProcessParameters: Ptr,
        SubSystemData: Ptr,
        ProcessHeap: Ptr,
        FastPebLock: Ptr,
        AtlThunkSListPtr: Ptr,
        IFEOKey: Ptr,
        CrossProcessFlags: Ptr,
        UserSharedInfoPtr: Ptr,
        SystemReserved: u32,
        AtlThunkSListPtr32: u32,
        ApiSetMap: Ptr,
        TlsExpansionCounter: Ptr,
        TlsBitmap: Ptr,
        TlsBitmapBits: [u32; 2],
        ReadOnlySharedMemoryBase: Ptr,
        SharedData: Ptr, // HotpatchInformation
        ReadOnlyStaticServerData: Ptr,
        AnsiCodePageData: Ptr,
        OemCodePageData: Ptr,
        UnicodeCaseTableData: Ptr,
        NumberOfProcessors: u32,
        NtGlobalFlag: u32,
        CriticalSectionTimeout: i64, // LARGE_INTEGER
        HeapSegmentReserve: Ptr,
        HeapSegmentCommit: Ptr,
        HeapDeCommitTotalFreeThreshold: Ptr,
        HeapDeCommitFreeBlockThreshold: Ptr,
        NumberOfHeaps: u32,
        MaximumNumberOfHeaps: u32,
        ProcessHeaps: Ptr,
        GdiSharedHandleTable: Ptr,
        ProcessStarterHelper: Ptr,
        GdiDCAttributeList: Ptr,
        LoaderLock: Ptr,
        OSMajorVersion: u32,
        OSMinorVersion: u32,
        OSBuildNumber: u16,
        OSCSDVersion: u16,
        OSPlatformId: u32,
        ImageSubsystem: u32,
        ImageSubsystemMajorVersion: u32,
        ImageSubsystemMinorVersion: Ptr,
        ActiveProcessAffinityMask: Ptr,
        GdiHandleBuffer: Array<u32> = if ptr_size == 8 { 60 } else { 34 },
        PostProcessInitRoutine: Ptr,
        TlsExpansionBitmap: Ptr,
        TlsExpansionBitmapBits: [u32; 32],
        SessionId: Ptr,
        AppCompatFlags: u64, // ULARGE_INTEGER
        AppCompatFlagsUser: u64, // ULARGE_INTEGER
        pShimData: Ptr,
        AppCompatInfo: Ptr,
        CSDVersion: UNICODE_STRING,
        ActivationContextData: Ptr,
        ProcessAssemblyStorageMap: Ptr,
        SystemDefaultActivationContextData: Ptr,
        SystemAssemblyStorageMap: Ptr,
        MinimumStackCommit: Ptr,
        FlsCallback: Ptr,
        FlsListHead: LIST_ENTRY,
        FlsBitmap: Ptr,
        FlsBitmapBits: [u32; 4],
        FlsHighIndex: Ptr,
        WerRegistrationData: Ptr,
        WerShipAssertPtr: Ptr,
        pUnused: Ptr, // pContextData
        pImageHeaderHash: Ptr,
        TracingFlags: u64,
        CsrServerReadOnlySharedMemoryBase: u64,
        TppWorkerpListLock: Ptr,
        TppWorkerpList: LIST_ENTRY,
        WaitOnAddressHashTable: [Ptr; 128],
    }

    pub struct PEB_LDR_DATA {
        Length: u32,
        Initialized: [u8; 4],
        SsHandle: Ptr,
        InLoadOrderModuleList: LIST_ENTRY,
        InMemoryOrderModuleList: LIST_ENTRY,
        InInitializationOrderModuleList: LIST_ENTRY,
        EntryInProgress: Ptr,
        ShutdownInProgress: u8,
        ShutdownThreadId: Ptr,
    }

    pub struct LDR_DATA_TABLE_ENTRY {
        InLoadOrderLinks: LIST_ENTRY,
        InMemoryOrderLinks: LIST_ENTRY,
        InInitializationOrderLinks: LIST_ENTRY,
        DllBase: Ptr,
        EntryPoint: Ptr,
        SizeOfImage: u32,
        FullDllName: UNICODE_STRING,
        BaseDllName: UNICODE_STRING,
        Flags: u32,
        LoadCount: u16,
    }

    pub struct LARGE_INTEGER {
        QuadPart: i64,
    }

    pub struct CURDIR {
        DosPath: UNICODE_STRING,
        Handle: Ptr,
    }

    pub struct RTL_USER_PROCESS_PARAMETERS {
        MaximumLength: u32,
        Length: u32,
        Flags: u32,
        DebugFlags: u32,
        ConsoleHandle: Ptr,
        ConsoleFlags: u32,
        StandardInput: Ptr,
        StandardOutput: Ptr,
        StandardError: Ptr,
        CurrentDirectory: CURDIR,
        DllPath: UNICODE_STRING,
        ImagePathName: UNICODE_STRING,
        CommandLine: UNICODE_STRING,
        Environment: Ptr,
        StartingX: u32,
        StartingY: u32,
        CountX: u32,
        CountY: u32,
        CountCharsX: u32,
        CountCharsY: u32,
        FillAttribute: u32,
        WindowFlags: u32,
        ShowWindowFlags: u32,
        WindowTitle: UNICODE_STRING,
        DesktopInfo: UNICODE_STRING,
        ShellInfo: UNICODE_STRING,
        RuntimeData: UNICODE_STRING,
    }
}

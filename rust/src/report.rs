//! The models of the JSON report.
use std::sync::Arc;

use indexmap::IndexMap;
use serde::{Deserialize, Deserializer, Serialize, de::Error};

use crate::{
    profiler_events::{AnyEvent, StackEntry, TracePosition},
    report_types::{
        hex_int, hex_int_list, hex_int_list_optional, hex_int_map_optional, hex_int_optional, model_dump_json,
    },
    string_enum,
};

pub const REPORT_VERSION: &str = "7.2.0";

/// The JSON schema of the report.
pub const REPORT_SCHEMA: &str =
    include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../speakeasy/resources/report.schema.json"));

/// ANSI and UTF-16 strings from one source.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct StringCollection {
    /// ASCII strings.
    #[serde(default)]
    pub ansi: Vec<String>,
    /// UTF-16LE strings.
    #[serde(default)]
    pub unicode: Vec<String>,
}

/// Strings of the input file, and strings that the guest made in memory.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct StringsReport {
    /// Strings in the data of the input file.
    #[serde(default)]
    pub r#static: StringCollection,
    /// Strings at the end of the emulation that are not in `static`.
    #[serde(default)]
    pub in_memory: StringCollection,
}

/// One memory region: an allocation of the memory manager, or one part of a module image.
///
/// The emulator splits the image of a module into one region for the headers and one region for each section.
/// Each part has the tag `emu.module`, and `module` and `section` give the image and the part.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct RegionInfo {
    /// Base address of the region.
    #[serde(with = "hex_int")]
    pub base: u64,
    /// Size of the region in bytes.
    pub size: u64,
    /// Permissions, such as `r-x` or `rw-`.
    pub permissions: String,
    /// Tag of the memory manager, such as `api.VirtualAlloc`, `api.heap.HeapAlloc` or `emu.stack`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
    /// File name of the module, such as `sample.exe` or `KERNEL32.DLL`, the same as `memory.modules[].name`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module: Option<String>,
    /// Name of the section, such as `.text`, or `headers` for the PE headers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub section: Option<String>,
}

string_enum! {
    /// Reason why a run or the emulation ended with an error.
    pub enum ErrorType {
        PerRunTimeLimit = "per_run_time_limit",
        TotalTimeLimit = "total_time_limit",
        InstructionLimit = "instruction_limit",
        ApiCallLimit = "api_call_limit",
        ApiLoopLimit = "api_loop_limit",
        UnsupportedApi = "unsupported_api",
        InternalError = "internal_error",
        EngineStopped = "engine_stopped",
        InvalidImage = "invalid_image",
        ChildProcessSkipped = "child_process_skipped",
        DllInitializationFailed = "dll_initialization_failed",
        ApiHandlerDidNotReturn = "api_handler_did_not_return",
        InvalidRead = "invalid_read",
        InvalidWrite = "invalid_write",
        InvalidFetch = "invalid_fetch",
        InvalidProtectRead = "invalid_protect_read",
        InvalidProtectWrite = "invalid_protect_write",
        InvalidProtectFetch = "invalid_protect_fetch",
        GuardPageViolation = "guard_page_violation",
        PrivilegedInstruction = "privileged_instruction",
        InvalidInstruction = "invalid_instruction",
        UnsupportedCpuFeature = "unsupported_cpu_feature",
        UnhandledInterrupt = "unhandled_interrupt",
        UnhandledException = "unhandled_exception",
        HardwareBreakpoint = "hardware_breakpoint",
        BugCheck = "bug_check",
    }
}

string_enum! {
    /// Kind of memory access that faulted.
    pub enum AccessType {
        Read = "read",
        Write = "write",
        Fetch = "fetch",
    }
}

/// One call site of an API loop.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ApiLoopSite {
    /// Name of the API in `module.function` form.
    pub api_name: String,
    /// Return address of the calls from this site.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "hex_int_optional")]
    pub return_address: Option<u64>,
    /// Number of calls from this site in the loop.
    pub calls: u64,
}

/// The API calls of a run after its last call from a new call site.
///
/// A call site is an API and a return address.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ApiLoop {
    /// Position of the first API call of the loop.
    pub start: TracePosition,
    /// Number of API calls in the loop.
    pub calls: u64,
    /// Call sites of the loop, the site with the most calls first.
    pub sites: Vec<ApiLoopSite>,
}

/// The type of an error. A string that is not an `ErrorType` comes from a report of a newer minor version.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AnyErrorType {
    Known(ErrorType),
    Unknown(String),
}

impl AnyErrorType {
    pub fn as_str(&self) -> &str {
        match self {
            Self::Known(value) => value.as_str(),
            Self::Unknown(value) => value,
        }
    }
}

impl From<ErrorType> for AnyErrorType {
    fn from(value: ErrorType) -> Self {
        Self::Known(value)
    }
}

impl PartialEq<ErrorType> for AnyErrorType {
    fn eq(&self, other: &ErrorType) -> bool {
        matches!(self, Self::Known(value) if value == other)
    }
}

/// Why a run, or the emulation, ended with an error.
///
/// The emulator fills only the fields that apply to the error `type`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ErrorInfo {
    /// Kind of error, such as `unsupported_api`, `api_call_limit`, `api_loop_limit` or `invalid_read`.
    pub r#type: AnyErrorType,
    /// Address of the instruction where the run stopped.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "hex_int_optional")]
    pub pc: Option<u64>,
    /// Disassembly of the instruction at `pc`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instruction: Option<String>,
    /// Memory address that the faulting access used.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "hex_int_optional")]
    pub address: Option<u64>,
    /// Kind of the faulting access: read, write or fetch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_type: Option<AccessType>,
    /// Register values at the time of the error.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "hex_int_map_optional")]
    pub registers: Option<IndexMap<String, u64>>,
    /// Stack slots at the time of the error, from the stack pointer up.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stack: Option<Vec<StackEntry>>,
    /// File name of the module that contains the faulting PC, for example `sample.exe`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pc_module: Option<String>,
    /// Offset of the faulting PC from the base of `pc_module`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pc_offset: Option<u64>,
    /// Memory region that contains `address`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address_region: Option<RegionInfo>,
    /// The memory regions nearest to `address` when `address` is not mapped.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nearby_regions: Option<Vec<RegionInfo>>,
    /// Thread ID at the time of the error.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tid: Option<u32>,
    /// Process ID at the time of the error.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    /// One line of text that tells what went wrong.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_summary: Option<String>,
    /// Traceback of an `internal_error`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traceback: Option<String>,
    /// Text of the exception of an `internal_error`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// Name of the API that has no handler, for `unsupported_api`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_name: Option<String>,
    /// Limit that ended the run: `limits.api_calls` of the config for `api_call_limit`,
    /// `limits.api_loop_calls` for `api_loop_limit`, or `limits.instructions` for `instruction_limit`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<u64>,
    /// Name of the API of the last call before the run ended, for `api_call_limit` and `api_loop_limit`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_api: Option<String>,
    /// The API loop that ended the run, for `api_loop_limit`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub r#loop: Option<ApiLoop>,
    /// Interrupt number, for `unhandled_interrupt`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interrupt_num: Option<u64>,
}

impl ErrorInfo {
    /// Create an error with a type and no other fields.
    pub fn new(error_type: ErrorType) -> Self {
        Self {
            r#type: error_type.into(),
            pc: None,
            instruction: None,
            address: None,
            access_type: None,
            registers: None,
            stack: None,
            pc_module: None,
            pc_offset: None,
            address_region: None,
            nearby_regions: None,
            tid: None,
            pid: None,
            context_summary: None,
            traceback: None,
            message: None,
            api_name: None,
            limit: None,
            last_api: None,
            r#loop: None,
            interrupt_num: None,
        }
    }
}

/// Read, write and execute counts of one memory region in one run.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RegionAccesses {
    /// Base of the region, as in `memory.layout`: for a module image, the base of its headers or section.
    #[serde(with = "hex_int")]
    pub region: u64,
    /// Number of reads in the region.
    pub reads: u64,
    /// Number of writes in the region.
    pub writes: u64,
    /// Number of instructions that ran in the region.
    pub execs: u64,
}

/// Read, write and execute counts of one symbol address in one run.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SymbolAccesses {
    /// Symbol name in `module.symbol` form.
    pub symbol: String,
    /// Number of reads that start at the symbol address.
    pub reads: u64,
    /// Number of writes that start at the symbol address.
    pub writes: u64,
    /// Number of instructions that ran at the symbol address.
    pub execs: u64,
}

/// Read, write and execute counts of the memory regions and the symbols that a run used.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct MemoryAccesses {
    /// Counts of each region that the run read, wrote or ran code in, in the order of `region`.
    #[serde(default)]
    pub regions: Vec<RegionAccesses>,
    /// Counts of each symbol address that the run read, wrote or ran code at, in the order of the address.
    #[serde(default)]
    pub symbols: Vec<SymbolAccesses>,
}

/// The position and the data of a dynamic code region when code ran in it.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DynamicCodeContents {
    /// Position when the emulator found code that ran in the region: the first time, or for a later snapshot,
    /// the first block in the region after the change.
    pub pos: TracePosition,
    /// Key in the top-level `data` of the region data at `pos`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_ref: Option<String>,
}

/// A dynamic code region where code ran.
///
/// The emulator watches the memory that the guest allocates, for example with `VirtualAlloc`, and adds a
/// region when the guest runs code in the region. With `memory.dynamic_code_contents`, the emulator adds one
/// more snapshot to `contents` each time that code runs in the region after the region changed, and control
/// came from outside the region.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DynamicCodeRegion {
    /// Base address of the region, as in `memory.layout`.
    #[serde(with = "hex_int")]
    pub region: u64,
    /// Size of the region in bytes.
    pub size: u64,
    /// Tag of the memory manager, such as `api.VirtualAlloc`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
    /// With `memory.dynamic_code_contents`, one snapshot for each time that code ran in the region with new
    /// data, in the order of `pos.seq`.
    pub contents: Vec<DynamicCodeContents>,
    /// True if the region changed and code ran in it again after the last snapshot that
    /// `memory.dynamic_code_contents.limit` allows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit_reached: Option<bool>,
}

string_enum! {
    /// Compression of a stored payload.
    pub enum ArtifactCompression {
        Zlib = "zlib",
    }
}

string_enum! {
    /// Text encoding of a stored payload.
    pub enum ArtifactEncoding {
        Base64 = "base64",
    }
}

/// One payload of the report.
///
/// The top-level `data` of the report keys each payload by the SHA-256 of its bytes. A `data_ref` field
/// elsewhere in the report holds such a key.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DataArtifact {
    /// Compression of the payload.
    pub compression: ArtifactCompression,
    /// Text encoding of the compressed payload.
    pub encoding: ArtifactEncoding,
    /// Size of the payload before compression, in bytes.
    pub size: u64,
    /// Payload, compressed and then encoded.
    pub data: String,
}

/// A file that the guest wrote completely, up to the end of the run.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DroppedFile {
    /// Emulated path of the file.
    pub path: String,
    /// Size of the file in bytes.
    pub size: u64,
    /// SHA-256 of the file data.
    pub sha256: String,
    /// Key in the top-level `data` of the file data.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_ref: Option<String>,
}

/// One memory region at the end of a run.
///
/// The emulator splits the image of a module into one region for the headers and one region for each section.
/// Each part has the tag `emu.module`, and `module` and `section` give the image and the part.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct MemoryRegion {
    /// Base address of the region.
    #[serde(with = "hex_int")]
    pub base: u64,
    /// Size of the region in bytes.
    pub size: u64,
    /// Permissions, such as `r-x` or `rw-`.
    pub permissions: String,
    /// Tag of the memory manager, such as `api.VirtualAlloc`, `api.heap.HeapAlloc` or `emu.stack`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
    /// File name of the module, such as `sample.exe` or `KERNEL32.DLL`, the same as `memory.modules[].name`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module: Option<String>,
    /// Name of the section, such as `.text`, or `headers` for the PE headers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub section: Option<String>,
    /// True if the guest freed the allocation of the region.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub freed: Option<bool>,
    /// Key in the top-level `data` of the region data: the images of the modules that load from a file, such
    /// as the input, the allocations and heaps of the guest (`api.*` tags), the regions with no tag that API
    /// handlers allocate for the guest, and the static TLS data (`emu.tls.*` tags).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_ref: Option<String>,
}

/// A module that is loaded at the end of a run.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct LoadedModule {
    /// File name of the module, such as `sample.exe`.
    pub name: String,
    /// Emulated path of the module.
    pub path: String,
    /// Base address of the module.
    #[serde(with = "hex_int")]
    pub base: u64,
    /// Size of the module image in bytes.
    pub size: u64,
}

/// Memory regions and loaded modules at the end of a run.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct MemoryLayout {
    /// Memory regions, with one region for the headers and one for each section of a module image.
    #[serde(default)]
    pub layout: Vec<Arc<MemoryRegion>>,
    /// Modules that are loaded at the end of the run.
    #[serde(default)]
    pub modules: Vec<LoadedModule>,
}

string_enum! {
    /// Kind of code that a run executes.
    pub enum RunType {
        ModuleEntry = "module_entry",
        DllEntry = "dll_entry",
        TlsCallback = "tls_callback",
        Export = "export",
        Shellcode = "shellcode",
        Thread = "thread",
        ServiceMain = "service_main",
        DependencyDllEntry = "dependency_dll_entry",
        DependencyTlsCallback = "dependency_tls_callback",
        Call = "call",
        DriverEntry = "driver_entry",
        DriverUnload = "driver_unload",
        DriverReinit = "driver_reinit",
        Irp = "irp",
    }
}

/// One run, and the events and data that the run collected.
///
/// A run starts at one address, such as the module entry point, an export, a TLS callback or a thread.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RunReport {
    /// Kind of code that the run executes, such as `module_entry`, `export` or `thread`.
    pub r#type: RunType,
    /// Detail for `type`, such as the export name (`#<ordinal>` for an export without a name), the TLS
    /// callback index, the dependency module or the IRP major function.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Address where the run started.
    #[serde(with = "hex_int")]
    pub start_address: u64,
    /// Arguments that the emulator gives to the code at `start_address`.
    #[serde(default, with = "hex_int_list")]
    pub args: Vec<u64>,
    /// ID of the process of the run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    /// ID of the thread of the run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tid: Option<u32>,
    /// Number of instructions that the run executed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instruction_count: Option<u64>,
    /// Number of API calls that the run made, also the calls that `events` leaves out as repeats.
    #[serde(default)]
    pub api_call_count: u64,
    /// Value of the return register when the run completed.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "hex_int_optional")]
    pub return_value: Option<u64>,
    /// Error that ended the run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<ErrorInfo>,
    /// Events of the run, in order.
    #[serde(default)]
    pub events: Arc<Vec<AnyEvent>>,
    /// Read, write and execute counts of the regions and the symbols.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accesses: Option<MemoryAccesses>,
    /// Dynamic code regions where code ran in the run, one entry for each region, in the order of the first
    /// time that code ran in the region.
    #[serde(default)]
    pub dynamic_code: Vec<DynamicCodeRegion>,
    /// Sorted addresses of the instructions that ran.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "hex_int_list_optional")]
    pub coverage: Option<Vec<u64>>,
    /// Files that the guest wrote completely, up to the end of the run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dropped_files: Option<Vec<DroppedFile>>,
    /// Memory regions and modules at the end of the run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory: Option<MemoryLayout>,
}

/// One process that the report refers to.
///
/// The report has an entry for the process of each run, for each process that the guest created, and for each
/// process that is the target of an event, such as a process that existed before the emulation.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ProcessInfo {
    /// Process ID, the same as the `pid` of runs and events.
    pub pid: u32,
    /// ID of the process that created this process, the `pos.pid` of its `process_create` event.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_pid: Option<u32>,
    /// Emulated path of the process image, such as `C:\Windows\explorer.exe`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Command line of the process.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command_line: Option<String>,
    /// Indexes in `runs` of the runs of the process.
    #[serde(default)]
    pub runs: Vec<usize>,
}

string_enum! {
    /// Architecture of the input.
    pub enum Arch {
        X86 = "x86",
        X64 = "x64",
    }
}

string_enum! {
    /// Kind of input file.
    pub enum FileType {
        Exe = "exe",
        Dll = "dll",
        Driver = "driver",
        Shellcode = "shellcode",
    }
}

fn get_report_version() -> String {
    REPORT_VERSION.to_string()
}

fn deserialize_report_version<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    let version = String::deserialize(deserializer)?;
    let major = |version: &str| version.split_once('.').map(|(major, _)| major.to_string());
    if major(&version) != major(REPORT_VERSION) {
        return Err(D::Error::custom(format_args!("report version '{version}' is not supported")));
    }
    Ok(version)
}

/// Report of one emulation: the input metadata, the runs and the payloads.
///
/// Machine words are `0x`-prefixed hex strings: addresses, pointers, handles, raw argument values, return
/// values, register values and exception codes. A 64-bit word can be above 2**53 or 2**63, and JavaScript, Go
/// `interface{}`, jq and int64 stores such as SQLite lose such a value as a JSON number with no error.
/// Quantities, such as sizes, counts, offsets, ticks and IDs, are JSON numbers.
///
/// A key is absent when Speakeasy did not collect its data: its option is off, or the data does not apply,
/// such as the memory layout in kernel mode. An empty list or object means that Speakeasy collected the data
/// and found nothing. A counter or a boolean is always present when Speakeasy collects it, also when it is 0
/// or false.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Report {
    /// Version of the report format.
    #[serde(default = "get_report_version", deserialize_with = "deserialize_report_version")]
    pub report_version: String,
    /// Wall-clock time in seconds, rounded to milliseconds, from the first start of the run queue to the end
    /// of the emulation.
    pub emulation_total_runtime: f64,
    /// Unix time in seconds of the first start of the run queue.
    pub timestamp: i64,
    /// Architecture of the input.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arch: Option<Arch>,
    /// Host path of the input file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// SHA-256 of the input.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Size of the input in bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    /// Kind of input file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file_type: Option<FileType>,
    /// Base address of the input image in the emulator.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "hex_int_optional")]
    pub image_base: Option<u64>,
    /// ID of the process that runs the input: the process of the input EXE, or the container process of a DLL
    /// or shellcode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    /// Errors that do not belong to one run, such as an `invalid_image` defect of the input PE.
    #[serde(default)]
    pub errors: Vec<ErrorInfo>,
    /// Strings of the input and of memory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub strings: Option<StringsReport>,
    /// Payloads of the report, keyed by SHA-256.
    #[serde(default)]
    pub data: IndexMap<String, Arc<DataArtifact>>,
    /// Processes of the runs and of the events, in the order of `pid`.
    #[serde(default)]
    pub processes: Vec<ProcessInfo>,
    /// Runs of the emulation, in the order that the runs started.
    #[serde(default)]
    pub runs: Vec<RunReport>,
}

impl Report {
    /// Write the report as JSON, compact or with `indent` spaces for each level. Fields without a value are left out.
    pub fn model_dump_json(&self, indent: Option<usize>) -> String {
        model_dump_json(self, indent)
    }
}

/// One file in `speakeasy_manifest.json` of the dropped-files archive.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FileManifestEntry {
    /// Emulated path of the file.
    pub path: String,
    /// Name of the zip member that has the file data.
    pub file_name: String,
    /// Size of the file in bytes.
    pub size: u64,
    /// SHA-256 of the file data.
    pub sha256: String,
}

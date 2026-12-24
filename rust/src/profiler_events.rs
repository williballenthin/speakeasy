//! The events of a run, as they appear in the report.
use std::fmt;

use indexmap::IndexMap;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error, ser::SerializeMap};
use serde_json::{Map, Value};

use crate::{
    report_types::{WideInt, hex_int, hex_int_map, hex_int_optional},
    string_enum,
};

string_enum! {
    /// Event type discriminators, as they appear in the `event` field of a report event.
    pub enum EventType {
        Api = "api",
        ProcessCreate = "process_create",
        MemAlloc = "mem_alloc",
        MemWrite = "mem_write",
        MemRead = "mem_read",
        MemProtect = "mem_protect",
        MemFree = "mem_free",
        ModuleLoad = "module_load",
        ThreadCreate = "thread_create",
        ThreadInject = "thread_inject",
        FileCreate = "file_create",
        FileOpen = "file_open",
        FileRead = "file_read",
        FileWrite = "file_write",
        FileDelete = "file_delete",
        DirectoryCreate = "directory_create",
        DirectoryDelete = "directory_delete",
        RegOpenKey = "reg_open_key",
        RegCreateKey = "reg_create_key",
        RegReadValue = "reg_read_value",
        RegWriteValue = "reg_write_value",
        RegListSubkeys = "reg_list_subkeys",
        RegDeleteKey = "reg_delete_key",
        RegDeleteValue = "reg_delete_value",
        NetDns = "net_dns",
        NetTraffic = "net_traffic",
        NetHttp = "net_http",
        Exception = "exception",
    }
}

/// The `event` field of an event struct. It always has the value `EventType::ALL[TYPE]`.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct Literal<const TYPE: u8>;

impl<const TYPE: u8> Literal<TYPE> {
    pub const VALUE: EventType = EventType::ALL[TYPE as usize];
}

impl<const TYPE: u8> fmt::Debug for Literal<TYPE> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        Self::VALUE.fmt(f)
    }
}

impl<const TYPE: u8> Serialize for Literal<TYPE> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        Self::VALUE.serialize(serializer)
    }
}

impl<'de, const TYPE: u8> Deserialize<'de> for Literal<TYPE> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = EventType::deserialize(deserializer)?;
        if value == Self::VALUE {
            Ok(Self)
        } else {
            Err(D::Error::custom(format_args!("the event type is '{value}', not '{}'", Self::VALUE)))
        }
    }
}

/// One pointer-size slot of the stack at the time of an error or an exception.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct StackEntry {
    /// Offset of the slot from the stack pointer, in bytes.
    pub offset: u64,
    /// Value in the slot.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "hex_int_optional")]
    pub value: Option<u64>,
    /// Base of the memory region that contains `value`, as in `memory.layout`: for a module image, the base
    /// of its headers or section.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "hex_int_optional")]
    pub region: Option<u64>,
}

/// Position of a record of a run: its number, the instruction count, the thread, the process and the pc.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct TracePosition {
    /// Number of the record in the run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seq: Option<u64>,
    /// Instruction count of the run at the time of the event, as in `instruction_count` of the run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tick: Option<u64>,
    /// ID of the thread that did the operation.
    pub tid: u32,
    /// ID of the process that did the operation.
    pub pid: u32,
    /// Address of the instruction that did the operation.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "hex_int_optional")]
    pub pc: Option<u64>,
}

string_enum! {
    /// How to read the `display` of an API argument.
    pub enum ApiArgType {
        Int = "int",
        Ptr = "ptr",
        Handle = "handle",
        Str = "str",
        Bool = "bool",
        Enum = "enum",
        Flags = "flags",
        Struct = "struct",
        Bytes = "bytes",
        Guid = "guid",
        Float = "float",
        Text = "text",
    }
}

/// One argument of an API call, as passed by the caller and as shown in the trace.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ApiArg {
    /// Parameter name from the API signature.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// How to read `display`: `int` (hex), `ptr` (address, hex), `handle` (hex), `str` (decoded string,
    /// unquoted), `bool` (TRUE or FALSE), `enum` (a member name), `flags` (member names joined by `|`, maybe
    /// with a hex remainder), `struct` (`{field: value, ...}` display text, not JSON), `bytes` (hex dump),
    /// `guid`, `float` (decimal), or `text` (a value decoded by a handler).
    pub r#type: ApiArgType,
    /// Raw value as the caller passed it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<WideInt>,
    /// Human readable rendering of the argument.
    pub display: String,
}

fn get_default_calls() -> u64 {
    1
}

/// One call to an API.
///
/// The profiler leaves out a call that repeats the API, pc, return address, shown arguments and return value
/// of one of the last 3 events of the run, and adds 1 to `calls` of that event.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ApiEvent {
    pub pos: TracePosition,
    #[serde(default)]
    pub event: Literal<{ EventType::Api as u8 }>,
    /// API name in `module.function` form, such as `kernel32.CreateFileA`.
    pub api_name: String,
    /// Arguments of the call.
    pub args: Vec<ApiArg>,
    /// Return value of the API, when the handler gives one.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "hex_int_optional")]
    pub return_value: Option<u64>,
    /// Address where the call returns to the caller.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "hex_int_optional")]
    pub return_address: Option<u64>,
    /// Number of calls that the event stands for: this call and the repeats that the profiler leaves out.
    #[serde(default = "get_default_calls")]
    pub calls: u64,
}

/// A process that the guest creates, such as with `CreateProcess` or `ShellExecute`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ProcessCreateEvent {
    pub pos: TracePosition,
    #[serde(default)]
    pub event: Literal<{ EventType::ProcessCreate as u8 }>,
    /// Emulated path of the image of the new process.
    pub path: String,
    /// Command line of the new process.
    pub command_line: String,
    /// ID of the new process.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
}

/// Memory that the guest allocates with `VirtualAlloc` or `VirtualAllocEx`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct MemAllocEvent {
    pub pos: TracePosition,
    #[serde(default)]
    pub event: Literal<{ EventType::MemAlloc as u8 }>,
    /// Image path of the target process.
    pub path: String,
    /// Base address of the allocation.
    #[serde(with = "hex_int")]
    pub base: u64,
    /// Size that the caller asked for, in bytes.
    pub size: u64,
    /// Requested permissions, such as `rw-`, in the format of `memory.layout[].permissions`.
    pub permissions: String,
    /// ID of the target process.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
}

/// Data that the guest writes to process memory with an API, such as `WriteProcessMemory`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct MemWriteEvent {
    pub pos: TracePosition,
    #[serde(default)]
    pub event: Literal<{ EventType::MemWrite as u8 }>,
    /// Image path of the target process.
    pub path: String,
    /// Start address of the write.
    #[serde(with = "hex_int")]
    pub base: u64,
    /// Number of bytes written.
    pub size: u64,
    /// Key in the top-level `data` of the bytes of the write.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_ref: Option<String>,
    /// ID of the target process.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
}

/// Data that the guest reads from process memory with an API, such as `ReadProcessMemory`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct MemReadEvent {
    pub pos: TracePosition,
    #[serde(default)]
    pub event: Literal<{ EventType::MemRead as u8 }>,
    /// Image path of the target process.
    pub path: String,
    /// Start address of the read.
    #[serde(with = "hex_int")]
    pub base: u64,
    /// Number of bytes read.
    pub size: u64,
    /// Key in the top-level `data` of the bytes of the read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_ref: Option<String>,
    /// ID of the target process.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
}

/// A change of page permissions with `VirtualProtect`, `VirtualProtectEx` or `NtProtectVirtualMemory`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct MemProtectEvent {
    pub pos: TracePosition,
    #[serde(default)]
    pub event: Literal<{ EventType::MemProtect as u8 }>,
    /// Image path of the target process.
    pub path: String,
    /// Base address of the range.
    #[serde(with = "hex_int")]
    pub base: u64,
    /// Size of the range in bytes.
    pub size: u64,
    /// Requested permissions, such as `r-x`, in the format of `memory.layout[].permissions`.
    pub permissions: String,
    /// ID of the target process.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
}

/// Memory that the guest frees.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct MemFreeEvent {
    pub pos: TracePosition,
    #[serde(default)]
    pub event: Literal<{ EventType::MemFree as u8 }>,
    /// Image path of the target process.
    pub path: String,
    /// Base address of the freed region.
    #[serde(with = "hex_int")]
    pub base: u64,
    /// Size of the freed region in bytes.
    pub size: u64,
    /// ID of the target process.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
}

/// A module that the guest loads at run time.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ModuleLoadEvent {
    pub pos: TracePosition,
    #[serde(default)]
    pub event: Literal<{ EventType::ModuleLoad as u8 }>,
    /// File name of the module, such as `urlmon.dll`, the same as `memory.modules[].name`.
    pub name: String,
    /// Emulated path of the module.
    pub path: String,
    /// Base address of the module.
    #[serde(with = "hex_int")]
    pub base: u64,
    /// Size of the module image in bytes.
    pub size: u64,
}

/// A thread that the guest creates in its own process.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ThreadCreateEvent {
    pub pos: TracePosition,
    #[serde(default)]
    pub event: Literal<{ EventType::ThreadCreate as u8 }>,
    /// Image path of the target process.
    pub path: String,
    /// Start address of the thread.
    #[serde(with = "hex_int")]
    pub start_address: u64,
    /// Parameter that the thread routine gets.
    #[serde(with = "hex_int")]
    pub param: u64,
    /// ID of the target process.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    /// ID of the new thread.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tid: Option<u32>,
}

/// A thread that the guest creates in another process, such as with `CreateRemoteThread`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ThreadInjectEvent {
    pub pos: TracePosition,
    #[serde(default)]
    pub event: Literal<{ EventType::ThreadInject as u8 }>,
    /// Image path of the target process.
    pub path: String,
    /// Start address of the thread.
    #[serde(with = "hex_int")]
    pub start_address: u64,
    /// Parameter that the thread routine gets.
    #[serde(with = "hex_int")]
    pub param: u64,
    /// ID of the target process.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    /// ID of the new thread.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tid: Option<u32>,
}

/// A file that the guest creates, or opens with a disposition that can create the file.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FileCreateEvent {
    pub pos: TracePosition,
    #[serde(default)]
    pub event: Literal<{ EventType::FileCreate as u8 }>,
    /// Emulated path of the file.
    pub path: String,
    /// File handle that the API returns.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "hex_int_optional")]
    pub handle: Option<u64>,
    /// Names of the disposition flags of the call, such as `CREATE_ALWAYS`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub open_flags: Option<Vec<String>>,
    /// Names of the access rights that the caller asks for, such as `GENERIC_READ`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_flags: Option<Vec<String>>,
}

/// A file that the guest opens without a create disposition.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FileOpenEvent {
    pub pos: TracePosition,
    #[serde(default)]
    pub event: Literal<{ EventType::FileOpen as u8 }>,
    /// Emulated path of the file.
    pub path: String,
    /// File handle that the API returns.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "hex_int_optional")]
    pub handle: Option<u64>,
    /// Names of the disposition flags of the call, such as `OPEN_EXISTING`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub open_flags: Option<Vec<String>>,
    /// Names of the access rights that the caller asks for, such as `GENERIC_READ`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_flags: Option<Vec<String>>,
}

/// Data that the guest reads from a file.
///
/// The profiler merges all reads of one path in a run into one event.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FileReadEvent {
    pub pos: TracePosition,
    #[serde(default)]
    pub event: Literal<{ EventType::FileRead as u8 }>,
    /// Emulated path of the file.
    pub path: String,
    /// File handle of the first read.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "hex_int_optional")]
    pub handle: Option<u64>,
    /// Total number of bytes that the guest read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    /// Key in the top-level `data` of the first bytes that the guest read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_ref: Option<String>,
    /// Address of the buffer of the first read.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "hex_int_optional")]
    pub buffer: Option<u64>,
}

/// Data that the guest writes to a file.
///
/// The profiler merges all writes to one path in a run into one event.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FileWriteEvent {
    pub pos: TracePosition,
    #[serde(default)]
    pub event: Literal<{ EventType::FileWrite as u8 }>,
    /// Emulated path of the file.
    pub path: String,
    /// File handle of the first write.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "hex_int_optional")]
    pub handle: Option<u64>,
    /// Total number of bytes that the guest wrote.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    /// Key in the top-level `data` of the first bytes that the guest wrote.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_ref: Option<String>,
    /// Address of the buffer of the first write.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "hex_int_optional")]
    pub buffer: Option<u64>,
}

/// A file that the guest deletes.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FileDeleteEvent {
    pub pos: TracePosition,
    #[serde(default)]
    pub event: Literal<{ EventType::FileDelete as u8 }>,
    /// Emulated path of the file.
    pub path: String,
}

/// A directory that the guest creates.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DirectoryCreateEvent {
    pub pos: TracePosition,
    #[serde(default)]
    pub event: Literal<{ EventType::DirectoryCreate as u8 }>,
    /// Emulated path of the directory.
    pub path: String,
}

/// A directory that the guest deletes.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DirectoryDeleteEvent {
    pub pos: TracePosition,
    #[serde(default)]
    pub event: Literal<{ EventType::DirectoryDelete as u8 }>,
    /// Emulated path of the directory.
    pub path: String,
}

/// A registry key that the guest opens.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RegOpenKeyEvent {
    pub pos: TracePosition,
    #[serde(default)]
    pub event: Literal<{ EventType::RegOpenKey as u8 }>,
    /// Path of the key.
    pub path: String,
    /// Key handle that the API returns.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "hex_int_optional")]
    pub handle: Option<u64>,
    /// Names of the access rights that the caller asks for, such as `KEY_READ`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_flags: Option<Vec<String>>,
}

/// A registry key that the guest creates or opens with a create API, such as `RegCreateKeyEx`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RegCreateKeyEvent {
    pub pos: TracePosition,
    #[serde(default)]
    pub event: Literal<{ EventType::RegCreateKey as u8 }>,
    /// Path of the key.
    pub path: String,
    /// Key handle that the API returns.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "hex_int_optional")]
    pub handle: Option<u64>,
    /// Disposition of the call, `REG_CREATED_NEW_KEY` or `REG_OPENED_EXISTING_KEY`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub open_flags: Option<Vec<String>>,
    /// Names of the access rights that the caller asks for, such as `KEY_READ`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_flags: Option<Vec<String>>,
}

/// A registry value that the guest reads.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RegReadValueEvent {
    pub pos: TracePosition,
    #[serde(default)]
    pub event: Literal<{ EventType::RegReadValue as u8 }>,
    /// Path of the key that has the value.
    pub path: String,
    /// Key handle of the call.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "hex_int_optional")]
    pub handle: Option<u64>,
    /// Name of the value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_name: Option<String>,
    /// Size of the value data in bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    /// Key in the top-level `data` of the first bytes of the value data.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_ref: Option<String>,
    /// Address of the output buffer.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "hex_int_optional")]
    pub buffer: Option<u64>,
}

/// A registry value that the guest writes.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RegWriteValueEvent {
    pub pos: TracePosition,
    #[serde(default)]
    pub event: Literal<{ EventType::RegWriteValue as u8 }>,
    /// Path of the key that has the value.
    pub path: String,
    /// Key handle of the call.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "hex_int_optional")]
    pub handle: Option<u64>,
    /// Name of the value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_name: Option<String>,
    /// Size of the value data in bytes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size: Option<u64>,
    /// Key in the top-level `data` of the first bytes of the value data.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_ref: Option<String>,
    /// Address of the input buffer.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "hex_int_optional")]
    pub buffer: Option<u64>,
}

/// A registry key whose subkeys the guest lists.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RegListSubkeysEvent {
    pub pos: TracePosition,
    #[serde(default)]
    pub event: Literal<{ EventType::RegListSubkeys as u8 }>,
    /// Path of the key.
    pub path: String,
    /// Key handle of the call.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "hex_int_optional")]
    pub handle: Option<u64>,
}

/// A registry key that the guest deletes.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RegDeleteKeyEvent {
    pub pos: TracePosition,
    #[serde(default)]
    pub event: Literal<{ EventType::RegDeleteKey as u8 }>,
    /// Path of the key.
    pub path: String,
    /// Key handle of the call.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "hex_int_optional")]
    pub handle: Option<u64>,
}

/// A registry value that the guest deletes.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RegDeleteValueEvent {
    pub pos: TracePosition,
    #[serde(default)]
    pub event: Literal<{ EventType::RegDeleteValue as u8 }>,
    /// Path of the key that had the value.
    pub path: String,
    /// Key handle of the call.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "hex_int_optional")]
    pub handle: Option<u64>,
    /// Name of the value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_name: Option<String>,
}

/// A host name that the guest looks up.
///
/// The profiler adds one event for each query and response in a run.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct NetDnsEvent {
    pub pos: TracePosition,
    #[serde(default)]
    pub event: Literal<{ EventType::NetDns as u8 }>,
    /// Host name of the lookup.
    pub query: String,
    /// IP address from `network.dns.names` in the config.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response: Option<String>,
}

string_enum! {
    /// Socket operation of a `net_traffic` event.
    pub enum NetTrafficType {
        Connect = "connect",
        Bind = "bind",
        Accept = "accept",
        DataIn = "data_in",
        DataOut = "data_out",
    }
}

string_enum! {
    /// Protocol of the socket type of a `net_traffic` event.
    pub enum NetTrafficProtocol {
        Tcp = "tcp",
        Udp = "udp",
        Raw = "raw",
        Unknown = "unknown",
    }
}

string_enum! {
    /// Protocol of a `net_http` event.
    pub enum NetHttpProtocol {
        Http = "http",
        Https = "https",
    }
}

/// A socket operation of the guest: connect, bind, accept, send or receive.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct NetTrafficEvent {
    pub pos: TracePosition,
    #[serde(default)]
    pub event: Literal<{ EventType::NetTraffic as u8 }>,
    /// Host name or IP address of the socket peer.
    pub server: String,
    /// Port of the socket peer.
    pub port: u64,
    /// Protocol of the socket type: `tcp`, `udp`, `raw`, or `unknown` for another socket type.
    pub proto: NetTrafficProtocol,
    /// Socket operation of the event.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub r#type: Option<NetTrafficType>,
    /// Key in the top-level `data` of the first bytes that the guest sent or received.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_ref: Option<String>,
    /// Name of the operation, such as `winsock.connect`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
}

/// An HTTP request that the guest sends with WinINet or WinHTTP.
///
/// The profiler adds one event for each server, port, protocol and headers in a run.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct NetHttpEvent {
    pub pos: TracePosition,
    #[serde(default)]
    pub event: Literal<{ EventType::NetHttp as u8 }>,
    /// Host name or address of the server.
    pub server: String,
    /// Port of the server.
    pub port: u64,
    /// `http`, or `https` for a secure request.
    pub proto: NetHttpProtocol,
    /// Headers of the request, as text.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub headers: Option<String>,
    /// Key in the top-level `data` of the first bytes of the request body.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_ref: Option<String>,
}

/// An exception that the emulator sends to a guest handler.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ExceptionEvent {
    pub pos: TracePosition,
    #[serde(default)]
    pub event: Literal<{ EventType::Exception as u8 }>,
    /// Disassembly of the instruction at `pos.pc`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instruction: Option<String>,
    /// Exception code, such as `0xc0000005`.
    #[serde(with = "hex_int")]
    pub exception_code: u64,
    /// Address of the handler that gets the exception.
    #[serde(with = "hex_int")]
    pub handler_address: u64,
    /// Register values at the time of the exception.
    #[serde(with = "hex_int_map")]
    pub registers: IndexMap<String, u64>,
    /// Memory address that caused an access violation or a guard page violation.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "hex_int_optional")]
    pub address: Option<u64>,
    /// File name of the module that contains `pos.pc`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pc_module: Option<String>,
    /// Offset of `pos.pc` from the base of `pc_module`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pc_offset: Option<u64>,
    /// Stack slots at the time of the exception.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stack: Option<Vec<StackEntry>>,
}

/// An event of a type that these models do not know, from a report of a newer minor version.
#[derive(Clone, Debug, PartialEq, Deserialize)]
pub struct UnknownEvent {
    pub pos: TracePosition,
    /// Type of the event. Not one of the known types.
    pub event: String,
    /// The other keys of the event.
    #[serde(flatten)]
    pub model_extra: Map<String, Value>,
}

impl Serialize for UnknownEvent {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(None)?;
        map.serialize_entry("pos", &self.pos)?;
        map.serialize_entry("event", &self.event)?;
        for (key, value) in self.model_extra.iter().filter(|(_, value)| !value.is_null()) {
            map.serialize_entry(key, value)?;
        }
        map.end()
    }
}

/// Define `AnyEvent` with one variant for each event type.
macro_rules! any_event {
    ($($variant:ident($event:ident)),+ $(,)?) => {
        /// An event of a run. The `event` field gives the type.
        #[derive(Clone, Debug, PartialEq, Serialize)]
        #[serde(untagged)]
        pub enum AnyEvent {
            $($variant($event),)+
            Unknown(UnknownEvent),
        }

        impl AnyEvent {
            /// Get the type of the event, or `None` for an event of an unknown type.
            pub fn event_type(&self) -> Option<EventType> {
                match self {
                    $(Self::$variant(_) => Some(EventType::$variant),)+
                    Self::Unknown(_) => None,
                }
            }

            pub fn pos(&self) -> &TracePosition {
                match self {
                    $(Self::$variant(event) => &event.pos,)+
                    Self::Unknown(event) => &event.pos,
                }
            }

            pub fn pos_mut(&mut self) -> &mut TracePosition {
                match self {
                    $(Self::$variant(event) => &mut event.pos,)+
                    Self::Unknown(event) => &mut event.pos,
                }
            }
        }

        $(impl From<$event> for AnyEvent {
            fn from(event: $event) -> Self {
                Self::$variant(event)
            }
        })+

        impl<'de> Deserialize<'de> for AnyEvent {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let value = Value::deserialize(deserializer)?;
                let event_type = value.get("event").and_then(Value::as_str).and_then(|name| name.parse().ok());
                match event_type {
                    $(Some(EventType::$variant) => serde_json::from_value(value).map(Self::$variant),)+
                    None => serde_json::from_value(value).map(Self::Unknown),
                }
                .map_err(D::Error::custom)
            }
        }
    };
}

any_event! {
    Api(ApiEvent),
    ProcessCreate(ProcessCreateEvent),
    MemAlloc(MemAllocEvent),
    MemWrite(MemWriteEvent),
    MemRead(MemReadEvent),
    MemProtect(MemProtectEvent),
    MemFree(MemFreeEvent),
    ModuleLoad(ModuleLoadEvent),
    ThreadCreate(ThreadCreateEvent),
    ThreadInject(ThreadInjectEvent),
    FileCreate(FileCreateEvent),
    FileOpen(FileOpenEvent),
    FileRead(FileReadEvent),
    FileWrite(FileWriteEvent),
    FileDelete(FileDeleteEvent),
    DirectoryCreate(DirectoryCreateEvent),
    DirectoryDelete(DirectoryDeleteEvent),
    RegOpenKey(RegOpenKeyEvent),
    RegCreateKey(RegCreateKeyEvent),
    RegReadValue(RegReadValueEvent),
    RegWriteValue(RegWriteValueEvent),
    RegListSubkeys(RegListSubkeysEvent),
    RegDeleteKey(RegDeleteKeyEvent),
    RegDeleteValue(RegDeleteValueEvent),
    NetDns(NetDnsEvent),
    NetTraffic(NetTrafficEvent),
    NetHttp(NetHttpEvent),
    Exception(ExceptionEvent),
}

impl AnyEvent {
    /// Get the key of the payload that the event refers to.
    pub fn data_ref(&self) -> Option<&str> {
        match self {
            Self::MemWrite(event) => event.data_ref.as_deref(),
            Self::MemRead(event) => event.data_ref.as_deref(),
            Self::FileRead(event) => event.data_ref.as_deref(),
            Self::FileWrite(event) => event.data_ref.as_deref(),
            Self::RegReadValue(event) => event.data_ref.as_deref(),
            Self::RegWriteValue(event) => event.data_ref.as_deref(),
            Self::NetTraffic(event) => event.data_ref.as_deref(),
            Self::NetHttp(event) => event.data_ref.as_deref(),
            _ => None,
        }
    }
}

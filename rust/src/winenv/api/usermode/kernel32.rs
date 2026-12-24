//! The API handlers of kernel32.dll.
use std::collections::HashMap;

use chrono::{DateTime, Datelike, NaiveDate, NaiveTime, Timelike, Utc};
use indexmap::IndexMap;
use speakeasy_macros::api_handler;

use crate::{
    bail,
    common::{PERM_MEM_EXEC, PERM_MEM_NONE, PERM_MEM_READ, PERM_MEM_WRITE},
    emu_struct::EmuStruct,
    errors::{EmuError, Result},
    memmgr::{ALLOCATION_GRANULARITY, MapOptions, PAGE_SIZE},
    pe::Pe,
    profiler::ProcessEventDetails,
    profiler_events::EventType,
    shared::Shared,
    util::{text, winpath},
    windows::{
        api_registry::{SymbolRef, module_name},
        common as winemu,
        fileman::{File, FileKind, FileManager, OpenOptions},
        guest_callbacks::{Coroutine, HandlerFunctionCall, HandlerResult, get_first_unmapped},
        handles::HandleTable,
        loaders::{ResourceEntry, ResourceId, RuntimeModule, get_prot_string},
        objman::{Event, IoCompletionPort, Object, Process, Snapshot, Thread},
        regman::RegistryManager,
        seh, thread_context,
        winemu::WindowsEmulator,
    },
    winenv::{
        api::{
            api::{self, ApiContext, ResourceIdentifier},
            compare::{Fold, fold_upper, get_string_order},
            state::{ModuleState, get_state},
            usermode::shlwapi,
        },
        arch as e_arch, codepage,
        defs::{
            enums::{
                COMPUTER_NAME_FORMAT, CREATE_TOOLHELP_SNAPSHOT_FLAGS as SNAPSHOT_FLAGS, FILE_ACCESS_FLAGS,
                FILE_CREATION_DISPOSITION, GET_FILEEX_INFO_LEVELS, LCTYPE, PAGE_PROTECTION_FLAGS,
                PROCESS_CREATION_FLAGS, THREAD_CREATION_FLAGS,
            },
            lookup::{decode, decode_flags},
            nt::{
                ddk,
                ntoskrnl::{TLS_EXPANSION_SLOTS, TLS_MINIMUM_AVAILABLE},
            },
            windows::{
                com as comdefs,
                kernel32::{self as k32defs, LCID},
                windows as windefs,
            },
        },
    },
};

const LANG_EN_US: u32 = 0x409;

const EN_US_LOCALE_STRINGS: &[(u32, &str)] = &[
    (LCTYPE::LOCALE_ILANGUAGE, "0409"),
    (LCTYPE::LOCALE_SLANGUAGE, "English (United States)"),
    (LCTYPE::LOCALE_SABBREVLANGNAME, "ENU"),
    (LCTYPE::LOCALE_SCOUNTRY, "United States"),
    (LCTYPE::LOCALE_IDEFAULTCODEPAGE, "437"),
    (LCTYPE::LOCALE_SISO639LANGNAME, "en"),
    (LCTYPE::LOCALE_SISO3166CTRYNAME, "US"),
    (LCTYPE::LOCALE_SNAME, "en-US"),
    (LCTYPE::LOCALE_SENGLISHDISPLAYNAME, "English (United States)"),
    (LCTYPE::LOCALE_SENGLISHLANGUAGENAME, "English"),
    (LCTYPE::LOCALE_SENGLISHCOUNTRYNAME, "United States"),
    (LCTYPE::LOCALE_IDEFAULTANSICODEPAGE, "1252"),
];

const EN_US_LOCALE_NUMBERS: &[(u32, u32)] = &[
    (LCTYPE::LOCALE_ILANGUAGE, LANG_EN_US),
    (LCTYPE::LOCALE_IDEFAULTCODEPAGE, codepage::OEM_CODE_PAGE),
    (LCTYPE::LOCALE_IDEFAULTANSICODEPAGE, codepage::ANSI_CODE_PAGE),
];

const NORM_IGNORECASE: u64 = 0x1;
const MOVEFILE_REPLACE_EXISTING: u64 = 0x1;
const MOVEFILE_DELAY_UNTIL_REBOOT: u64 = 0x4;

const CREATE_WAITABLE_TIMER_MANUAL_RESET: u64 = 0x1;
const DUPLICATE_CLOSE_SOURCE: u64 = 0x1;

const FILE_MAP_COPY: u64 = 0x0001;
const FILE_MAP_WRITE: u64 = 0x0002;
const FILE_MAP_READ: u64 = 0x0004;
const FILE_MAP_EXECUTE: u64 = 0x0020;
const FILE_MAP_ALL_ACCESS: u64 = 0xF001F;

const IMAGE_FILE_LARGE_ADDRESS_AWARE: u16 = 0x0020;

/// The time stamp counter counts nanoseconds, as a 1 GHz processor does.
const TSC_FREQUENCY: u64 = 1_000_000_000;

pub const PROCESSOR_COUNT: u32 = 2;
const ALL_PROCESSOR_GROUPS: u64 = 0xFFFF;

const APPMODEL_ERROR_NO_PACKAGE: u32 = 15700;

const PATHCCH_MAX_CCH: u64 = 0x8000;

const ERROR_BAD_ARGUMENTS: u32 = 160;
const ERROR_OLD_WIN_VERSION: u32 = 1150;

const FILE_NAME_OPENED: u64 = 0x8;
const VOLUME_NAME_DOS: u64 = 0x0;
const VOLUME_NAME_GUID: u64 = 0x1;
const VOLUME_NAME_NT: u64 = 0x2;
const VOLUME_NAME_NONE: u64 = 0x4;
const VOLUME_NAME_MASK: u64 = 0x7;

const VER_MINORVERSION: u64 = 0x1;
const VER_MAJORVERSION: u64 = 0x2;
const VER_BUILDNUMBER: u64 = 0x4;
const VER_PLATFORMID: u64 = 0x8;
const VER_SERVICEPACKMINOR: u64 = 0x10;
const VER_SERVICEPACKMAJOR: u64 = 0x20;
const VER_PRODUCT_TYPE: u64 = 0x80;
const VER_CONDITION_MASK: u64 = 0x7;
const SERVICE_PACK_BUILDS: &[(i64, u16)] = &[(6001, 1), (6002, 2), (7601, 1)];

const JobObjectBasicAccountingInformation: u64 = 1;
const JobObjectBasicLimitInformation: u64 = 2;
const JobObjectExtendedLimitInformation: u64 = 9;

const ACPI_PROVIDER: u64 = 0x41435049;
const FIRM_PROVIDER: u64 = 0x4649524D;
const RSMB_PROVIDER: u64 = 0x52534D42;

const ATOM_RESERVED: u64 = 0xC000;
const GB: u64 = 1024 * 1024 * 1024;

const VOLUME_SERIAL_NUMBER: u32 = 0x6C2E1F4A;

/// Set the last error, and return a value from the handler.
macro_rules! fail {
    ($emu:ident, $error:ident, $value:expr) => {{
        $emu.set_last_error(windefs::$error)?;
        return Ok($value);
    }};
}

fn get_virtual_alloc_error(status: u32) -> u32 {
    match status {
        ddk::STATUS_INVALID_PARAMETER => windefs::ERROR_INVALID_PARAMETER,
        ddk::STATUS_NO_MEMORY => windefs::ERROR_NOT_ENOUGH_MEMORY,
        _ => windefs::ERROR_INVALID_ADDRESS,
    }
}

fn get_smbios_structure(kind: u8, handle: u16, formatted: &[u8], strings: &[&str]) -> Vec<u8> {
    let mut data = vec![kind, 4 + formatted.len() as u8];
    data.extend(handle.to_le_bytes());
    data.extend(formatted);
    for string in strings {
        data.extend(string.as_bytes());
        data.push(0);
    }
    if strings.is_empty() {
        data.push(0);
    }
    data.push(0);
    data
}

fn get_raw_smbios_data() -> Vec<u8> {
    let bios = [1, 2, 0, 0xF0, 3, 0xFF, 0x08, 0, 0, 0, 0, 0, 0, 0];
    let mut tables = get_smbios_structure(0, 0, &bios, &["Dell Inc.", "1.20.0", "03/14/2023"]);
    let system = [
        1, 2, 3, 4, //
        0x4c, 0x4c, 0x45, 0x44, 0x00, 0x4a, 0x35, 0x10, 0x80, 0x4b, 0xb4, 0xc0, 0x4f, 0x4e, 0x44,
        0x33, //
        6, 5, 6,
    ];
    let names = ["Dell Inc.", "OptiPlex 7090", "1.0", "7J5D3N3", "0A6F", "OptiPlex"];
    tables.extend(get_smbios_structure(1, 1, &system, &names));
    for (level, config, size_kb, ecc, cache_type, ways) in
        [(1, 0x0180, 384, 4, 4, 9), (2, 0x0181, 4096, 5, 5, 7), (3, 0x0182, 16384, 5, 5, 8)]
    {
        let mut cache = vec![1];
        for word in [config, size_kb, size_kb, 0x20, 0x20] {
            cache.extend(u16::to_le_bytes(word));
        }
        cache.extend([0, ecc, cache_type, ways]);
        cache.extend(u32::from(size_kb).to_le_bytes());
        cache.extend(u32::from(size_kb).to_le_bytes());
        tables.extend(get_smbios_structure(7, 0x0700 + level - 1, &cache, &[&format!("L{level} Cache")]));
    }
    tables.extend(get_smbios_structure(127, 0xFFFF, &[], &[]));
    let mut data = vec![0, 3, 3, 0];
    data.extend((tables.len() as u32).to_le_bytes());
    data.extend(tables);
    data
}

/// Compare two resource types or names as Windows does: integer IDs by value, strings without case.
fn is_same_res_identifier(a: &ResourceIdentifier, b: &ResourceId) -> bool {
    match (a, b) {
        (ResourceIdentifier::Id(a), ResourceId::Id(b)) => *a == u64::from(*b),
        (ResourceIdentifier::Name(a), ResourceId::Name(b)) => a.to_uppercase() == b.to_uppercase(),
        _ => false,
    }
}

/// The files that a FindFirstFile call matched.
#[derive(Clone)]
struct FileFind {
    files: Shared<std::vec::IntoIter<(String, bool)>>,
}

/// The volumes that a FindFirstVolume call enumerates.
#[derive(Clone)]
struct VolumeFind {
    volumes: Shared<std::vec::IntoIter<String>>,
}

struct Kernel32State {
    heaps: Vec<u64>,
    curr_local_atom: u64,
    local_atom_table: IndexMap<u64, (String, u64)>,
    /// Find handles are not kernel objects, so CloseHandle does not close them.
    find_files: HandleTable<FileFind>,
    find_volumes: HandleTable<VolumeFind>,
    tick_counter: i64,
    perf_base: i64,
    start_time: i64,
    boot_time: i64,
    /// The desktop and title strings of GetStartupInfo, by process and character width.
    startup_info: HashMap<(Shared<Process>, usize), [u64; 2]>,
}

impl ModuleState for Kernel32State {
    fn new(emu: &WindowsEmulator) -> Self {
        let tick_counter = winemu::START_TICK_COUNT as i64;
        Self {
            heaps: Vec::new(),
            curr_local_atom: 0xC000,
            local_atom_table: IndexMap::new(),
            find_files: HandleTable::new(emu.handle_allocator.clone()),
            find_volumes: HandleTable::new(emu.handle_allocator.clone()),
            tick_counter,
            perf_base: 0x5FD27D571F - tick_counter * 10000,
            start_time: emu.start_time,
            boot_time: emu.start_time - tick_counter * 10000,
            startup_info: HashMap::new(),
        }
    }
}

fn state(emu: &mut WindowsEmulator) -> &mut Kernel32State {
    get_state(emu)
}

/// Advance the tick count by 1 ms and return it.
pub fn get_tick_count(emu: &mut WindowsEmulator) -> Result<u64> {
    advance_tick_count(emu, 1)?;
    Ok(state(emu).tick_counter as u64)
}

/// Advance the tick count by 1 ms and return the system time as a FILETIME value.
pub fn get_system_time(emu: &mut WindowsEmulator) -> Result<u64> {
    let tick_count = get_tick_count(emu)? as i64;
    Ok((state(emu).boot_time + tick_count * 10000) as u64)
}

/// Advance the tick count by 1 ms and return the local time.
///
/// The time zone that GetTimeZoneInformation reports has no bias.
pub fn get_local_time(emu: &mut WindowsEmulator) -> Result<DateTime<Utc>> {
    winemu::get_datetime_from_filetime(get_system_time(emu)?)
}

/// Get the time of the boot as a FILETIME value.
pub fn get_boot_time(emu: &mut WindowsEmulator) -> u64 {
    state(emu).boot_time as u64
}

/// Advance the tick count by 1 ms and return the performance counter, which counts 100 ns units.
pub fn get_performance_counter(emu: &mut WindowsEmulator) -> Result<u64> {
    let tick_count = get_tick_count(emu)? as i64;
    Ok((state(emu).perf_base + tick_count * 10000) as u64)
}

/// Move the tick count, the system time and the performance counter forward, and write the new time to
/// KUSER_SHARED_DATA.
///
/// # Errors
/// `Value`: if the time does not fit in KUSER_SHARED_DATA.
pub fn advance_tick_count(emu: &mut WindowsEmulator, millisec: u64) -> Result<()> {
    let state = state(emu);
    let tick_count = i128::from(state.tick_counter) + i128::from(millisec);
    let system_time = i128::from(state.boot_time) + tick_count * 10000;
    state.tick_counter = i64::try_from(tick_count).unwrap_or(i64::MAX);
    if [tick_count * 10000, system_time].iter().any(|time| time >> 32 > i32::MAX.into()) {
        bail!(Value, "'i' format requires -2147483648 <= number <= 2147483647");
    }
    emu.update_user_shared_time(tick_count as u64)
}

/// Move the tick count, the system time, the performance counter and the time stamp counter forward.
pub fn advance_clock(emu: &mut WindowsEmulator, millisec: u64) -> Result<()> {
    advance_tick_count(emu, millisec)?;
    emu.emu_eng.advance_tsc(millisec.wrapping_mul(TSC_FREQUENCY / 1000));
    Ok(())
}

pub fn get_system_time_struct(emu: &WindowsEmulator, quad: u64) -> Result<k32defs::SYSTEMTIME> {
    let mut st = k32defs::SYSTEMTIME::new(emu.get_ptr_size());
    let dt = winemu::get_datetime_from_filetime(quad)?;
    st.wYear = dt.year() as u16;
    st.wMonth = dt.month() as u16;
    st.wDayOfWeek = dt.weekday().num_days_from_sunday() as u16;
    st.wDay = dt.day() as u16;
    st.wHour = dt.hour() as u16;
    st.wMinute = dt.minute() as u16;
    st.wSecond = dt.second() as u16;
    st.wMilliseconds = (quad / 10000 % 1000) as u16;
    Ok(st)
}

fn get_date(st: &k32defs::SYSTEMTIME) -> Option<NaiveDate> {
    // The first and the last year of a FILETIME that Windows converts.
    let year = Some(st.wYear).filter(|year| (1601..=30827).contains(year))?;
    NaiveDate::from_ymd_opt(year.into(), st.wMonth.into(), st.wDay.into())
}

/// Get the time of a SYSTEMTIME, or `None` if a field is out of range.
fn get_datetime(st: &k32defs::SYSTEMTIME) -> Option<DateTime<Utc>> {
    let millisecond = Some(st.wMilliseconds).filter(|millisecond| *millisecond < 1000)?;
    let time = get_date(st)?.and_hms_milli_opt(
        st.wHour.into(),
        st.wMinute.into(),
        st.wSecond.into(),
        millisecond.into(),
    )?;
    Some(time.and_utc())
}

fn get_filetime_struct(emu: &WindowsEmulator, time: u64) -> k32defs::FILETIME {
    let mut ft = k32defs::FILETIME::new(emu.get_ptr_size());
    ft.dwLowDateTime = time as u32;
    ft.dwHighDateTime = (time >> 32) as u32;
    ft
}

fn add_local_atom(emu: &mut WindowsEmulator, s: &str) -> u64 {
    let atom = find_local_atom(emu, s);
    let state = state(emu);
    if let Some((_, count)) = atom.and_then(|atom| state.local_atom_table.get_mut(&atom)) {
        *count += 1;
        return atom.unwrap_or(0);
    }
    // Each new atom gets a new number, also after a delete. Windows uses the numbers again.
    let atom = state.curr_local_atom;
    state.local_atom_table.insert(atom, (s.to_owned(), 1));
    state.curr_local_atom += 1;
    atom
}

fn find_local_atom(emu: &mut WindowsEmulator, s: &str) -> Option<u64> {
    let name = s.to_lowercase();
    let mut atoms = state(emu).local_atom_table.iter();
    atoms.find(|(_, (atom_name, _))| atom_name.to_lowercase() == name).map(|(atom, _)| *atom)
}

fn delete_local_atom(emu: &mut WindowsEmulator, atom: u64) -> bool {
    let table = &mut state(emu).local_atom_table;
    let Some((_, count)) = table.get_mut(&atom) else { return false };
    *count -= 1;
    if *count == 0 {
        table.shift_remove(&atom);
    }
    true
}

fn get_local_atom_name(emu: &mut WindowsEmulator, atom: u64) -> Option<String> {
    state(emu).local_atom_table.get(&atom).map(|(name, _)| name.clone())
}

/// Get an open snapshot, or `None` if the handle does not refer to a snapshot.
fn get_snapshot(emu: &WindowsEmulator, handle: u64) -> Option<Shared<Snapshot>> {
    emu.get_handle_object(handle)
}

/// Test if a handle is one of the standard handles of the current process and has no object.
///
/// SetStdHandle can make an open handle a standard handle, and that handle still refers to its object.
fn is_std_handle(emu: &mut WindowsEmulator, handle: u64) -> bool {
    let is_standard = emu.get_current_process().is_some_and(|proc| {
        let proc = proc.borrow();
        [proc.stdin(), proc.stdout(), proc.stderr()].contains(&handle)
    });
    is_standard && !emu.with_handle_table(|table| table.contains(handle))
}

/// Map the header of a new heap and return its address, which is the heap handle.
pub fn create_heap(emu: &mut WindowsEmulator) -> Result<u64> {
    let heap = api::create_heap(emu)?;
    state(emu).heaps.push(heap);
    Ok(heap)
}

fn get_max_int(emu: &WindowsEmulator) -> u64 {
    if emu.get_ptr_size() == 4 { u32::MAX.into() } else { u64::MAX }
}

pub fn get_max_application_address(emu: &WindowsEmulator) -> u64 {
    if emu.get_ptr_size() == 4 { 0x7FFEFFFF } else { 0x7FFFFFFEFFFF }
}

fn current_process(emu: &WindowsEmulator) -> Result<Shared<Process>> {
    emu.get_current_process().ok_or_else(|| EmuError::Value("no process is active".to_owned()))
}

fn current_thread(emu: &WindowsEmulator) -> Result<Shared<Thread>> {
    emu.get_current_thread().ok_or_else(|| EmuError::Value("no thread is active".to_owned()))
}

fn get_process(emu: &WindowsEmulator, handle: u64) -> Option<Shared<Process>> {
    emu.get_handle_object(handle)
}

fn get_thread(emu: &WindowsEmulator, handle: u64) -> Option<Shared<Thread>> {
    emu.get_handle_object(handle)
}

fn read_dword(emu: &mut WindowsEmulator, address: u64) -> Result<u32> {
    Ok(u32::from_le_bytes(emu.mem_read_array(address)?))
}

/// Encode a string with its terminator.
fn encode_terminated(string: &str, width: usize) -> Result<Vec<u8>> {
    let mut data = api::encode_string(string, width)?;
    data.extend(std::iter::repeat_n(0, width));
    Ok(data)
}

/// Write a string and its terminator to the start of an array field.
fn set_text(field: &mut [u8], string: &str, width: usize) -> Result<()> {
    let data = encode_terminated(string, width)?;
    let Some(start) = field.get_mut(..data.len()) else {
        bail!(Value, "Can only assign sequence of same size");
    };
    start.copy_from_slice(&data);
    Ok(())
}

fn take_chars(string: &str, count: usize) -> String {
    string.chars().take(count).collect()
}

fn count_chars(string: &str) -> u64 {
    string.chars().count() as u64
}

fn map_view_access_to_emu_perms(desired_access: u64, mapping_protect: u32) -> u32 {
    let mut perms = PERM_MEM_NONE;
    if desired_access & (FILE_MAP_READ | FILE_MAP_COPY | FILE_MAP_EXECUTE | FILE_MAP_ALL_ACCESS) != 0 {
        perms |= PERM_MEM_READ;
    }
    if desired_access & (FILE_MAP_WRITE | FILE_MAP_COPY | FILE_MAP_ALL_ACCESS) != 0 {
        perms |= PERM_MEM_WRITE;
    }
    if desired_access & (FILE_MAP_EXECUTE | FILE_MAP_ALL_ACCESS) != 0 {
        perms |= PERM_MEM_EXEC;
    }
    if perms == PERM_MEM_NONE {
        perms = api::win_perms_to_emu_perms(mapping_protect);
        if perms == PERM_MEM_NONE {
            perms = PERM_MEM_READ;
        }
    }
    perms
}

pub fn find_resource(
    pe: &RuntimeModule,
    name: &ResourceIdentifier,
    r#type: &ResourceIdentifier,
) -> Option<ResourceEntry> {
    let resources = &pe.get_pe_metadata()?.resources;
    let mut matches = resources
        .iter()
        .filter(|res| is_same_res_identifier(r#type, &res.type_id) && is_same_res_identifier(name, &res.id));
    matches.next().cloned()
}

fn get_parent_pid(emu: &WindowsEmulator, proc: &Shared<Process>) -> u32 {
    let proc = proc.borrow();
    if proc.pid() == 4 {
        return 0;
    }
    let parent = match proc.name.to_lowercase().as_str() {
        "smss" => "system",
        "csrss" | "wininit" | "winlogon" => "smss",
        "services" | "lsass" => "wininit",
        "svchost" => "services",
        "explorer" => "winlogon",
        _ => "explorer",
    };
    let mut processes = emu.get_processes().iter();
    processes.find(|proc| proc.borrow().name.to_lowercase() == parent).map_or(0, |proc| proc.borrow().pid())
}

fn write_process_entry(
    emu: &mut WindowsEmulator,
    ctx: &ApiContext,
    pe32: u64,
    proc: &Shared<Process>,
) -> Result<()> {
    let cw = ctx.get_char_width();
    let mut pe = k32defs::PROCESSENTRY32::new(emu.get_ptr_size(), cw);
    pe.dwSize = read_dword(emu, pe32)?;
    pe.th32ProcessID = proc.borrow().pid();
    pe.cntThreads = proc.borrow().threads.len().max(1) as u32;
    pe.th32ParentProcessID = get_parent_pid(emu, proc);
    pe.pcPriClassBase = 8;
    set_text(&mut pe.szExeFile, &take_chars(&proc.borrow().image, k32defs::MAX_PATH - 1), cw)?;
    api::mem_write(emu, pe32, &pe.get_bytes())
}

/// Get the next object of a snapshot list, or the first object for a call that restarts the enumeration.
///
/// The process list and the thread list of a snapshot are the live lists of the emulator.
fn next_process(emu: &WindowsEmulator, snap: &Shared<Snapshot>, restart: bool) -> Option<Shared<Process>> {
    let mut snap = snap.borrow_mut();
    let index = if restart { 0 } else { snap.process_index };
    snap.process_index = index + 1;
    if snap.has_processes { emu.get_processes().get(index).cloned() } else { None }
}

fn next_thread(snap: &Shared<Snapshot>, restart: bool) -> Option<Shared<Thread>> {
    let mut snap = snap.borrow_mut();
    let index = if restart { 0 } else { snap.thread_index };
    snap.thread_index = index + 1;
    snap.thread_owner.as_ref().and_then(|proc| proc.borrow().threads.get(index).cloned())
}

fn next_module(snap: &Shared<Snapshot>, restart: bool) -> Option<Shared<RuntimeModule>> {
    let mut snap = snap.borrow_mut();
    let index = if restart { 0 } else { snap.module_index };
    snap.module_index = index + 1;
    snap.modules.get(index).cloned()
}

fn enum_process(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext, restart: bool) -> Result<bool> {
    let &[hSnapshot, lppe] = argv else { unreachable!() };
    let Some(snap) = get_snapshot(emu, hSnapshot) else { fail!(emu, ERROR_INVALID_HANDLE, false) };
    if lppe == 0 {
        return Ok(false);
    }
    let Some(proc) = next_process(emu, &snap, restart) else { fail!(emu, ERROR_NO_MORE_FILES, false) };
    write_process_entry(emu, ctx, lppe, &proc)?;
    Ok(true)
}

fn enum_thread(emu: &mut WindowsEmulator, argv: &[u64], restart: bool) -> Result<bool> {
    let &[hSnapshot, lpte] = argv else { unreachable!() };
    let Some(snap) = get_snapshot(emu, hSnapshot) else { fail!(emu, ERROR_INVALID_HANDLE, false) };
    if lpte == 0 {
        return Ok(false);
    }
    let Some(thread) = next_thread(&snap, restart) else { fail!(emu, ERROR_NO_MORE_FILES, false) };
    let mut te = k32defs::THREADENTRY32::new(emu.get_ptr_size());
    emu.mem_cast(&mut te, lpte)?;
    te.th32ThreadID = thread.borrow().tid;
    te.th32OwnerProcessID = snap.borrow().pid;
    api::mem_write(emu, lpte, &te.get_bytes())?;
    Ok(true)
}

fn write_module_entry(
    emu: &mut WindowsEmulator,
    ctx: &ApiContext,
    mod32: u64,
    module: &Shared<RuntimeModule>,
    pid: u32,
) -> Result<()> {
    let cw = ctx.get_char_width();
    let mut entry = k32defs::MODULEENTRY32::new(emu.get_ptr_size(), cw);
    emu.mem_cast(&mut entry, mod32)?;
    {
        let module = module.borrow();
        entry.th32ProcessID = pid;
        entry.modBaseAddr = module.base;
        entry.modBaseSize = module.image_size as u32;
        entry.hModule = module.base;
        set_text(&mut entry.szModule, &take_chars(&module.name, k32defs::MAX_MODULE_NAME32), cw)?;
        set_text(&mut entry.szExePath, &take_chars(&module.emu_path, k32defs::MAX_PATH - 1), cw)?;
    }
    // The padding between the fields keeps the bytes of the guest.
    let bytes = entry.get_bytes();
    let mut data = emu.mem_read(mod32, bytes.len())?;
    for field in entry.fields() {
        let range = field.offset..field.offset + field.size;
        data[range.clone()].copy_from_slice(&bytes[range]);
    }
    api::mem_write(emu, mod32, &data)
}

fn enum_module(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext, restart: bool) -> Result<bool> {
    let &[hSnapshot, lpme] = argv else { unreachable!() };
    let Some(snap) = get_snapshot(emu, hSnapshot) else { fail!(emu, ERROR_INVALID_HANDLE, false) };
    if lpme == 0 {
        return Ok(false);
    }
    let Some(module) = next_module(&snap, restart) else { fail!(emu, ERROR_NO_MORE_FILES, false) };
    let pid = snap.borrow().pid;
    write_module_entry(emu, ctx, lpme, &module, pid)?;
    Ok(true)
}

fn virtual_protect(
    emu: &mut WindowsEmulator,
    proc: Option<&Shared<Process>>,
    lpAddress: u64,
    dwSize: u64,
    flNewProtect: u64,
    lpflOldProtect: u64,
) -> Result<u32> {
    // NtProtectVirtualMemory rejects a size of 0 before it looks for the memory at the address.
    if dwSize == 0 {
        fail!(emu, ERROR_INVALID_PARAMETER, 0);
    }
    if lpflOldProtect == 0 || !emu.get_mem_maps().iter().any(|map| map.borrow().contains(lpAddress)) {
        return Ok(0);
    }
    // Windows changes every page that the range touches.
    let page_mask = PAGE_SIZE - 1;
    let addr = lpAddress & !page_mask;
    let end = (u128::from(lpAddress) + u128::from(dwSize) + u128::from(page_mask)) & !u128::from(page_mask);
    let size = u64::try_from(end - u128::from(addr)).unwrap_or(u64::MAX);
    let new = api::win_perms_to_emu_perms(flNewProtect as u32);
    if get_first_unmapped(emu, addr, size) != addr {
        fail!(emu, ERROR_INVALID_ADDRESS, 0);
    }
    // Windows returns the protection of the first page.
    let old_prot = api::get_page_protection(emu, addr);
    let guard = flNewProtect & u64::from(PAGE_PROTECTION_FLAGS::PAGE_GUARD) != 0;
    emu.protect_pages(addr, size, new, guard)?;
    api::write_dword(emu, lpflOldProtect, old_prot)?;
    if let Some(proc) = proc {
        let details = ProcessEventDetails {
            base: Some(addr),
            size: Some(size),
            permissions: Some(get_prot_string(new)),
            ..Default::default()
        };
        api::record_process_event(emu, proc, EventType::MemProtect, details)?;
    }
    Ok(1)
}

/// Expand the inserts and escapes of a message definition.
///
/// Return `None` for a definition that ends with a lone % or has inserts but no arguments.
fn expand_message(
    emu: &mut WindowsEmulator,
    text: &str,
    flags: u64,
    arguments: u64,
    cw: usize,
) -> Result<Option<String>> {
    let ptr_size = emu.get_ptr_size() as u64;
    let ignore = flags & u64::from(k32defs::FORMAT_MESSAGE_IGNORE_INSERTS) != 0;
    let wrap = flags & u64::from(k32defs::FORMAT_MESSAGE_MAX_WIDTH_MASK) != 0;
    let mut slots = arguments;
    if arguments != 0 && flags & u64::from(k32defs::FORMAT_MESSAGE_ARGUMENT_ARRAY) == 0 {
        slots = emu.read_ptr(arguments)?;
    }
    let mut out = String::new();
    let mut chars = text.chars();
    while let Some(ch) = chars.next() {
        if ch == '\r' || ch == '\n' {
            if ch == '\r' && chars.as_str().starts_with('\n') {
                chars.next();
            }
            out.push_str(if wrap { " " } else { "\r\n" });
            continue;
        }
        if ch != '%' {
            out.push(ch);
            continue;
        }
        let Some(esc) = chars.next() else { return Ok(None) };
        match esc {
            '1'..='9' if !ignore => {
                let mut number = u64::from(esc) - u64::from('0');
                if let Some(digit) = chars.clone().next().and_then(|next| next.to_digit(10)) {
                    number = number * 10 + u64::from(digit);
                    chars.next();
                }
                let mut spec = "s";
                if let Some((format, rest)) =
                    chars.as_str().strip_prefix('!').and_then(|rest| rest.split_once('!'))
                {
                    spec = format;
                    chars = rest.chars();
                }
                if slots == 0 {
                    return Ok(None);
                }
                let fmt = format!("%{spec}");
                let first = slots.wrapping_add((number.wrapping_sub(1)).wrapping_mul(ptr_size));
                let count = api::get_va_arg_count(emu, &fmt);
                let values = api::va_args(emu, first, count)?;
                out += &api::do_str_format(emu, &fmt, &values, cw == 2)?;
            }
            '0' => break,
            'n' => out.push_str("\r\n"),
            'r' => out.push('\r'),
            't' => out.push('\t'),
            _ => {
                if ignore {
                    out.push('%');
                }
                out.push(esc);
            }
        }
    }
    Ok(Some(out))
}

/// Write the SYSTEMTIME at `src`, moved by `sign` times the time zone bias, to `dst`.
///
/// A NULL `tzi` is the current time zone, which GetTimeZoneInformation reports with no bias.
fn shift_system_time(emu: &mut WindowsEmulator, tzi: u64, src: u64, dst: u64, sign: i64) -> Result<u32> {
    let bias = if tzi != 0 { i64::from(read_dword(emu, tzi)? as i32) } else { 0 };
    let mut st = k32defs::SYSTEMTIME::new(emu.get_ptr_size());
    emu.mem_cast(&mut st, src)?;
    let quad = get_datetime(&st).map(|dt| winemu::get_filetime(&dt) + sign * bias * 60 * 10_000_000);
    let out = quad.and_then(|quad| u64::try_from(quad).ok());
    let Some(out) = out.and_then(|quad| get_system_time_struct(emu, quad).ok()) else {
        fail!(emu, ERROR_INVALID_PARAMETER, 0);
    };
    api::mem_write(emu, dst, &out.get_bytes())?;
    Ok(1)
}

/// Return -1, 0 or 1 for two strings if a pointer is NULL, as lstrcmp does.
fn compare_null_strings(lpString1: u64, lpString2: u64) -> Option<i32> {
    match (lpString1, lpString2) {
        (0, 0) => Some(0),
        (0, _) => Some(-1),
        (_, 0) => Some(1),
        _ => None,
    }
}

fn compare_strings(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext, fold: Fold) -> Result<i32> {
    let cw = ctx.get_char_width();
    let &[lpString1, lpString2] = argv else { unreachable!() };
    if let Some(order) = compare_null_strings(lpString1, lpString2) {
        return Ok(order);
    }
    let cs1 = emu.read_mem_string(lpString1, cw, 0)?;
    let cs2 = emu.read_mem_string(lpString2, cw, 0)?;
    ctx.arg("lpString1").set_display(&cs1);
    ctx.arg("lpString2").set_display(&cs2);
    // lstrcmp is CompareString with the user locale, minus 2.
    Ok(get_string_order(&cs1, &cs2, fold))
}

/// Get the length of a counted string of CompareString, or `None` if the pointer or the count is not valid.
/// A length of -1 means that the string ends with a NUL.
fn get_string_count(string: u64, count: u64) -> Option<i32> {
    let count = count as i32;
    (count >= -1 && (string != 0 || count == 0)).then_some(count)
}

fn compare_locale_strings(
    emu: &mut WindowsEmulator,
    argv: &[u64],
    cw: usize,
    ctx: &ApiContext,
) -> Result<i32> {
    let &[flags, string1, count1, string2, count2] = argv else { unreachable!() };
    let mut texts = Vec::new();
    for (i, (ptr, count)) in [(string1, count1), (string2, count2)].into_iter().enumerate() {
        let Some(count) = get_string_count(ptr, count) else { fail!(emu, ERROR_INVALID_PARAMETER, 0) };
        let text = match usize::try_from(count) {
            Err(_) => emu.read_mem_string(ptr, cw, 0)?,
            Ok(count) => api::decode_string(&emu.mem_read(ptr, cw * count)?, cw)?,
        };
        ctx.args.at(2 + 2 * i).set_display(&text);
        texts.push(text);
    }
    let fold = if flags & NORM_IGNORECASE != 0 { Fold::LinguisticIgnoreCase } else { Fold::Linguistic };
    Ok(2 + get_string_order(&texts[0], &texts[1], fold))
}

/// Return the path of an open file in the form that `flags` selects.
///
/// Return `None` when the path has no drive letter or the drive is not known.
fn get_final_path(emu: &WindowsEmulator, path: &str, flags: u64) -> Option<String> {
    let drive = winpath::get_drive(path);
    let rest = &path[drive.len()..];
    if drive.chars().count() != 2 || !rest.starts_with('\\') {
        return None;
    }
    let drive = drive.to_uppercase();
    match flags & VOLUME_NAME_MASK {
        VOLUME_NAME_DOS => Some(format!("\\\\?\\{drive}{rest}")),
        VOLUME_NAME_NONE => Some(rest.to_owned()),
        VOLUME_NAME_GUID => {
            let disk = emu.driveman.get_drive(&format!("{drive}\\"), "")?;
            let volume = disk.volume_guid_path.as_deref().filter(|volume| !volume.is_empty())?;
            Some(format!("{}{rest}", volume.trim_end_matches('\\')))
        }
        _ => {
            let link = format!("\\??\\{drive}");
            let (_, device) = emu.om.symlinks.iter().find(|(name, _)| name.to_uppercase() == link)?;
            (!device.is_empty()).then(|| format!("{device}{rest}"))
        }
    }
}

/// Copy a heap block to a new block of `size` bytes, and return the new block. The old block stays allocated.
fn reallocate(emu: &mut WindowsEmulator, block: u64, size: u64, heap: &str) -> Result<u64> {
    let Some(map) = emu.get_address_map(block) else { return Ok(0) };
    let (map_size, tag) = (map.borrow().size, map.borrow().tag.clone());
    let Some(tag) = tag else { bail!(Value, "'NoneType' object has no attribute 'startswith'") };
    if !tag.starts_with("api.heap") {
        return Ok(0);
    }
    let data = emu.mem_read(block, map_size.min(size) as usize)?;
    let new_buf = emu.heap_alloc(size, heap)?;
    if new_buf != 0 {
        api::mem_write(emu, new_buf, &data)?;
    }
    Ok(new_buf)
}

/// Whether the first and the last byte of a range are mapped.
fn is_range_valid(emu: &WindowsEmulator, address: u64, size: u64) -> bool {
    address != 0
        && size != 0
        && emu.is_address_valid(address)
        && address.checked_add(size - 1).is_some_and(|last| emu.is_address_valid(last))
}

/// Replace the first use of each environment variable in a string.
fn expand_environment(emu: &WindowsEmulator, string: &str) -> String {
    let mut chars: Vec<char> = string.chars().collect();
    for (name, value) in emu.get_env() {
        let variable: Vec<char> = format!("%{}%", name.to_lowercase()).chars().collect();
        let lower: Vec<char> = chars.iter().collect::<String>().to_lowercase().chars().collect();
        if let Some(start) = lower.windows(variable.len()).position(|window| window == variable) {
            let start = start.min(chars.len());
            let end = (start + variable.len()).min(chars.len());
            chars.splice(start..end, value.chars());
        }
    }
    chars.into_iter().collect()
}

/// Create a thread of `process`, and record the event. Return the handle, or 0 if the run queue is full.
#[allow(clippy::too_many_arguments)]
fn start_thread(
    emu: &mut WindowsEmulator,
    process: &Shared<Process>,
    start_address: u64,
    parameter: u64,
    lpThreadId: u64,
    name: Option<&str>,
    is_suspended: bool,
    event_type: EventType,
) -> Result<u64> {
    let thread = emu.create_thread(start_address, parameter, Some(process), name, is_suspended)?;
    let Some((handle, thread)) = thread else { return Ok(0) };
    let id = thread.borrow().id;
    if lpThreadId != 0 {
        api::write_dword(emu, lpThreadId, id)?;
    }
    let details = ProcessEventDetails {
        start_address: Some(start_address),
        param: Some(parameter),
        tid: Some(id),
        ..Default::default()
    };
    api::record_process_event(emu, process, event_type, details)?;
    emu.set_last_error(windefs::ERROR_SUCCESS)?;
    Ok(handle)
}

/// Open the object with the name at `lpName`.
fn open_named_object(emu: &mut WindowsEmulator, ctx: &ApiContext, lpName: u64) -> Result<u64> {
    if lpName == 0 {
        fail!(emu, ERROR_INVALID_PARAMETER, 0);
    }
    let obj_name = emu.read_mem_string(lpName, ctx.get_char_width(), 0)?;
    ctx.arg("lpName").set_display(&obj_name);
    match emu.get_object_from_name(&obj_name) {
        Some(obj) => Ok(emu.get_object_handle(&obj).unwrap_or(0)),
        None => fail!(emu, ERROR_FILE_NOT_FOUND, 0),
    }
}

/// Copy a string to the output buffer of LCMapString, without a change of its characters.
fn map_locale_string(
    emu: &mut WindowsEmulator,
    lpSrcStr: u64,
    mut cchSrc: u64,
    lpDestStr: u64,
    cchDest: u64,
    cw: usize,
) -> Result<u64> {
    if lpSrcStr != 0 && cchSrc as u32 == u32::MAX {
        cchSrc = emu.mem_string_len(lpSrcStr, cw)? as u64 + 1;
    }
    if lpSrcStr == 0 || cchSrc == 0 {
        fail!(emu, ERROR_INVALID_PARAMETER, 0);
    }
    if lpDestStr == 0 || cchDest == 0 {
        fail!(emu, ERROR_SUCCESS, cchSrc);
    }
    if cchDest < cchSrc {
        fail!(emu, ERROR_INSUFFICIENT_BUFFER, 0);
    }
    let data = emu.mem_read(lpSrcStr, cchSrc.saturating_mul(cw as u64) as usize)?;
    api::mem_write(emu, lpDestStr, &data)?;
    Ok(cchSrc)
}

/// Combine the two halves of a file size or offset. A value that is too large gives the largest offset.
fn combine_offset(high: u64, low: u64) -> u64 {
    u64::try_from(u128::from(high) << 32 | u128::from(low)).unwrap_or(u64::MAX)
}

/// Get a free range for a view of a file mapping, or the base 0 if another allocation uses `base_address`.
fn get_view_range(emu: &WindowsEmulator, size: u64, base_address: u64) -> Result<(u64, u64)> {
    if base_address == 0 {
        return emu.get_valid_ranges(size, None, Some(ALLOCATION_GRANULARITY));
    }
    let (base, size) = emu.get_valid_ranges(size, Some(base_address), None)?;
    Ok((if base == base_address { base } else { 0 }, size))
}

/// Map a view of a file mapping at `base_address`, or at any free address when `base_address` is 0.
fn map_view(emu: &mut WindowsEmulator, argv: &[u64], base_address: u64) -> Result<u64> {
    const TAG_PREFIX: &str = "api.MapViewOfFile";
    let &[hmap, access, offset_high, offset_low, bytes_to_map] = argv else { unreachable!() };
    let Some(mapping) = FileManager::get_mapping(emu, hmap) else { fail!(emu, ERROR_INVALID_HANDLE, 0) };
    if base_address & 0xFFFF != 0 {
        fail!(emu, ERROR_INVALID_ADDRESS, 0);
    }
    let file = mapping.borrow().backed_file.clone();
    let (mapping_size, prot) = (mapping.borrow().size, mapping.borrow().prot);
    let full_offset = combine_offset(offset_high, offset_low);
    let view_perms = map_view_access_to_emu_perms(access, prot);
    let (buf, size);
    if let Some(file) = file {
        let mut data = file.borrow_mut().get_contents()?;
        data.drain(..data.len().min(usize::try_from(full_offset).unwrap_or(usize::MAX)));
        if bytes_to_map != 0 {
            data.truncate(usize::try_from(bytes_to_map).unwrap_or(usize::MAX));
        }
        let fname = winpath::basename(&file.borrow().path).replace('.', "_");

        // SEC_IMAGE maps the file as an image, and not as the bytes of the file.
        if prot & PAGE_PROTECTION_FLAGS::SEC_IMAGE != 0 {
            let pe = Pe::parse(&data)?;
            let image_size = pe.headers.image_size;
            let (base, view_size) = get_view_range(emu, image_size, base_address)?;
            if base == 0 {
                fail!(emu, ERROR_INVALID_ADDRESS, 0);
            }
            let tag = format!("{TAG_PREFIX}.{fname}.0x{base:x}");
            let options =
                MapOptions { base: Some(base), perms: view_perms, tag: Some(&tag), ..Default::default() };
            emu.mem_map(image_size, options)?;
            mapping.borrow_mut().add_view(base, full_offset, view_size, access as u32);
            api::mem_write(emu, base, &pe.mapped)?;
            (buf, size) = (base, view_size);
        } else {
            let (base, view_size) = get_view_range(emu, data.len() as u64, base_address)?;
            if base == 0 {
                fail!(emu, ERROR_INVALID_ADDRESS, 0);
            }
            let options =
                MapOptions { base: Some(base), perms: view_perms, shared: true, ..Default::default() };
            buf = emu.mem_map(view_size, options)?;
            size = view_size;
            if let Some(map) = emu.get_address_map(buf) {
                map.borrow_mut().tag = Some(format!("{TAG_PREFIX}.{fname}.0x{buf:x}"));
            }
            mapping.borrow_mut().add_view(buf, full_offset, size, access as u32);
            api::mem_write(emu, buf, &data)?;
            emu.set_last_error(windefs::ERROR_SUCCESS)?;
        }
    } else {
        let bytes_to_map =
            if bytes_to_map != 0 { bytes_to_map } else { mapping_size.saturating_sub(full_offset) };
        let (base, view_size) = match get_view_range(emu, bytes_to_map, base_address) {
            Err(EmuError::OutOfMemory(_)) => fail!(emu, ERROR_NOT_ENOUGH_MEMORY, 0),
            range => range?,
        };
        if base == 0 {
            fail!(emu, ERROR_INVALID_ADDRESS, 0);
        }
        let options = MapOptions {
            base: Some(base),
            perms: view_perms,
            tag: Some(TAG_PREFIX),
            shared: true,
            ..Default::default()
        };
        buf = emu.mem_map(view_size, options)?;
        size = view_size;
        emu.set_last_error(windefs::ERROR_SUCCESS)?;
        mapping.borrow_mut().add_view(buf, full_offset, size, access as u32);
    }

    let views: Vec<_> = mapping.borrow().views.iter().map(|(base, view)| (*base, view.clone())).collect();
    for (base, view) in views {
        if base != buf && view.size == size && view.offset == full_offset {
            let data = emu.mem_read(base, size as usize)?;
            api::mem_write(emu, buf, &data)?;
        }
    }
    Ok(buf)
}

/// Read the two file names of CopyFile and MoveFile, or `None` with the last error set if a name is missing.
fn read_file_names(
    emu: &mut WindowsEmulator,
    ctx: &ApiContext,
    lpExistingFileName: u64,
    lpNewFileName: u64,
) -> Result<Option<(String, String)>> {
    let cw = ctx.get_char_width();
    let mut names = [String::new(), String::new()];
    let params = [("lpExistingFileName", lpExistingFileName), ("lpNewFileName", lpNewFileName)];
    for (name, (param, ptr)) in names.iter_mut().zip(params) {
        if ptr != 0 {
            *name = emu.read_mem_string(ptr, cw, 0)?;
            ctx.arg(param).set_display(&*name);
        }
    }
    let [existing_name, new_name] = names;
    if existing_name.is_empty() || new_name.is_empty() {
        fail!(emu, ERROR_INVALID_PARAMETER, None);
    }
    Ok(Some((existing_name, new_name)))
}

/// Move the file pointer by `distance` from the start point of a method, and return the new position, or `None` with
/// the last error set for a position before the start of the file.
fn move_file_pointer(
    emu: &mut WindowsEmulator,
    file: &Shared<File>,
    distance: i64,
    dwMoveMethod: u64,
) -> Result<Option<u64>> {
    let start = match u32::try_from(dwMoveMethod) {
        Ok(windefs::FILE_CURRENT) => file.borrow().tell(),
        Ok(windefs::FILE_END) => file.borrow_mut().get_size()?,
        _ => 0,
    };
    // A position is a signed 64-bit integer.
    let offset = start.checked_add_signed(distance).filter(|offset| i64::try_from(*offset).is_ok());
    let Some(offset) = offset else { fail!(emu, ERROR_NEGATIVE_SEEK, None) };
    file.borrow_mut().seek(offset);
    Ok(Some(offset))
}

fn create_event(
    emu: &mut WindowsEmulator,
    name: u64,
    manual_reset: bool,
    initial_state: bool,
    ctx: &ApiContext,
) -> Result<u64> {
    let (evt_name, obj) = read_object_name(emu, ctx, "lpName", name, ctx.get_char_width())?;
    if let Some(obj) = obj {
        let hnd = emu.get_object_handle(&obj).unwrap_or(0);
        fail!(emu, ERROR_ALREADY_EXISTS, hnd);
    }
    let (hnd, evt) = emu.create_event(&evt_name)?;
    {
        let mut evt = evt.borrow_mut();
        evt.manual_reset = manual_reset;
        evt.signaled = initial_state;
    }
    emu.set_last_error(windefs::ERROR_SUCCESS)?;
    Ok(hnd)
}

/// Read the name of a kernel object, and get the object that has it.
fn read_object_name(
    emu: &mut WindowsEmulator,
    ctx: &ApiContext,
    param: &str,
    name: u64,
    cw: usize,
) -> Result<(String, Option<Object>)> {
    if name == 0 {
        return Ok((String::new(), None));
    }
    let name = emu.read_mem_string(name, cw, 0)?;
    ctx.arg(param).set_display(&name);
    let obj = emu.get_object_from_name(&name);
    Ok((name, obj))
}

/// Create a waitable timer in the non-signaled state. It is an event that SetWaitableTimer signals.
fn create_waitable_timer(
    emu: &mut WindowsEmulator,
    ctx: &ApiContext,
    lpTimerName: u64,
    manual_reset: bool,
    cw: usize,
) -> Result<u64> {
    let (timer_name, obj) = read_object_name(emu, ctx, "lpTimerName", lpTimerName, cw)?;
    if let Some(obj) = obj {
        let hnd = emu.get_object_handle(&obj).unwrap_or(0);
        fail!(emu, ERROR_ALREADY_EXISTS, hnd);
    }
    let (hnd, evt) = emu.create_event(&timer_name)?;
    {
        let mut evt = evt.borrow_mut();
        evt.signaled = false;
        evt.manual_reset = manual_reset;
    }
    emu.set_last_error(windefs::ERROR_SUCCESS)?;
    Ok(hnd)
}

/// Tell that the process has no package identity, because it is a desktop app.
fn get_no_package(emu: &mut WindowsEmulator, length_ptr: u64) -> Result<u32> {
    if length_ptr != 0 {
        api::write_dword(emu, length_ptr, 0)?;
    }
    Ok(APPMODEL_ERROR_NO_PACKAGE)
}

/// Write a WIN32_FIND_DATA with the name and the type of a file.
fn write_find_data(
    emu: &mut WindowsEmulator,
    lpFindFileData: u64,
    name: &str,
    is_dir: bool,
    cw: usize,
) -> Result<()> {
    let mut find_data = k32defs::WIN32_FIND_DATA::new(emu.get_ptr_size(), cw);
    find_data.dwFileAttributes =
        if is_dir { windefs::FILE_ATTRIBUTE_DIRECTORY } else { windefs::FILE_ATTRIBUTE_NORMAL };
    let name = api::encode_string(name, cw)?;
    let Some(field) = find_data.cFileName.get_mut(..name.len()) else {
        bail!(Value, "Can only assign sequence of same size");
    };
    field.copy_from_slice(&name);
    api::mem_write(emu, lpFindFileData, &find_data.get_bytes())
}

/// Get the context of a thread that does not run, or the CPU context for a thread that has none.
fn get_stored_context(emu: &mut WindowsEmulator, thread: &Shared<Thread>) -> Result<thread_context::Context> {
    let context = thread.borrow().ctx.clone();
    match context {
        Some(context) => Ok(context),
        None => emu.get_thread_context(None),
    }
}

/// Get the module of a module handle. A handle of 0 is the main module.
fn get_resource_module(emu: &WindowsEmulator, hModule: u64) -> Option<Shared<RuntimeModule>> {
    if hModule == 0 {
        return emu.modules.first().cloned();
    }
    emu.get_mod_from_addr(hModule).filter(|module| module.borrow().base == hModule)
}

/// Return the address of the IMAGE_RESOURCE_DATA_ENTRY of a resource, which is the resource handle, or 0.
fn find_resource_entry(
    emu: &mut WindowsEmulator,
    ctx: &ApiContext,
    hModule: u64,
    lpName: u64,
    lpType: u64,
) -> Result<u64> {
    let cw = ctx.get_char_width();
    let Some(pe) = get_resource_module(emu, hModule) else { return Ok(0) };
    let name = api::read_res_identifier(emu, ctx, "lpName", cw, lpName)?;
    let r#type = api::read_res_identifier(emu, ctx, "lpType", cw, lpType)?;
    let pe = pe.borrow();
    let Some(res) = find_resource(&pe, &name, &r#type) else { return Ok(0) };
    Ok(pe.base + res.entry_rva)
}

/// Return the base and the resources of a module that match the type, name and language, or `None` with the last error
/// set.
fn get_resources(
    emu: &mut WindowsEmulator,
    hModule: u64,
    r#type: Option<&ResourceIdentifier>,
    name: Option<&ResourceIdentifier>,
    lang: u64,
) -> Result<Option<(u64, Vec<ResourceEntry>)>> {
    let Some(pe) = get_resource_module(emu, hModule) else {
        fail!(emu, ERROR_RESOURCE_DATA_NOT_FOUND, None);
    };
    let base = pe.borrow().base;
    let mut resources = pe.borrow().get_pe_metadata().map(|metadata| metadata.resources.clone());
    let resources = resources.get_or_insert_default();
    if resources.is_empty() {
        fail!(emu, ERROR_RESOURCE_DATA_NOT_FOUND, None);
    }
    if let Some(r#type) = r#type {
        resources.retain(|resource| is_same_res_identifier(r#type, &resource.type_id));
        if resources.is_empty() {
            fail!(emu, ERROR_RESOURCE_TYPE_NOT_FOUND, None);
        }
    }
    if let Some(name) = name {
        resources.retain(|resource| is_same_res_identifier(name, &resource.id));
        if resources.is_empty() {
            fail!(emu, ERROR_RESOURCE_NAME_NOT_FOUND, None);
        }
    }
    if lang != 0 {
        resources.retain(|resource| u64::from(resource.lang_id) == lang);
    }
    Ok(Some((base, std::mem::take(resources))))
}

/// Call `func` once for each ID, with the ID in place of `None` in `args`.
///
/// A string ID is passed in a buffer that is valid only during the call.
async fn enum_resources(
    co: &mut Coroutine,
    cw: usize,
    func: u64,
    args: &[Option<u64>],
    ids: impl Iterator<Item = ResourceId>,
) -> Result<u32> {
    let mut unique: Vec<ResourceId> = Vec::new();
    for id in ids {
        if !unique.contains(&id) {
            unique.push(id);
        }
    }
    for id in unique {
        let (value, buf) = match id {
            ResourceId::Id(id) => (u64::from(id), 0),
            ResourceId::Name(name) => {
                let data = encode_terminated(&name, cw)?;
                let emu = co.emu();
                let buf = emu.mem_alloc(data.len() as u64, "api.enum_resource")?;
                api::mem_write(emu, buf, &data)?;
                (buf, buf)
            }
        };
        let args: Vec<u64> = args.iter().map(|arg| arg.unwrap_or(value)).collect();
        let _memory = (buf != 0).then(|| co.free_on_exit(&[buf]));
        if co.guest_call(func, &args).await as u32 == 0 {
            co.emu().set_last_error(windefs::ERROR_RESOURCE_ENUM_USER_STOP)?;
            return Ok(0);
        }
    }
    Ok(1)
}

async fn enum_resource_types(co: &mut Coroutine, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
    let (hModule, lpEnumFunc, lParam) = (argv[0], argv[1], argv[2]);
    let lang = argv.get(4).copied().unwrap_or(0);
    let Some((base, resources)) = get_resources(co.emu(), hModule, None, None, lang)? else { return Ok(0) };
    let ids = resources.into_iter().map(|resource| resource.type_id);
    enum_resources(co, ctx.get_char_width(), lpEnumFunc, &[Some(base), None, Some(lParam)], ids).await
}

async fn enum_resource_names(co: &mut Coroutine, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
    let (hModule, lpType, lpEnumFunc, lParam) = (argv[0], argv[1], argv[2], argv[3]);
    let lang = argv.get(5).copied().unwrap_or(0);
    let cw = ctx.get_char_width();
    let r#type = api::read_res_identifier(co.emu(), ctx, "lpType", cw, lpType)?;
    let found = get_resources(co.emu(), hModule, Some(&r#type), None, lang)?;
    let Some((base, resources)) = found else { return Ok(0) };
    let ids = resources.into_iter().map(|resource| resource.id);
    enum_resources(co, cw, lpEnumFunc, &[Some(base), Some(lpType), None, Some(lParam)], ids).await
}

async fn enum_resource_languages(co: &mut Coroutine, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
    let (hModule, lpType, lpName, lpEnumFunc, lParam) = (argv[0], argv[1], argv[2], argv[3], argv[4]);
    let lang = argv.get(6).copied().unwrap_or(0);
    let cw = ctx.get_char_width();
    let r#type = api::read_res_identifier(co.emu(), ctx, "lpType", cw, lpType)?;
    let name = api::read_res_identifier(co.emu(), ctx, "lpName", cw, lpName)?;
    let found = get_resources(co.emu(), hModule, Some(&r#type), Some(&name), lang)?;
    let Some((base, resources)) = found else { return Ok(0) };
    let args = [Some(base), Some(lpType), Some(lpName), None, Some(lParam)];
    let ids = resources.into_iter().map(|resource| ResourceId::Id(resource.lang_id));
    enum_resources(co, cw, lpEnumFunc, &args, ids).await
}

/// Whether a condition of a VerSetConditionMask mask is true for the two values of a version field.
fn check_version(con_mask: u64, bit: u64, current: i64, wanted: i64) -> bool {
    match con_mask >> (3 * bit.ilog2()) & VER_CONDITION_MASK {
        1 => current == wanted,
        2 => current > wanted,
        3 => current >= wanted,
        4 => current < wanted,
        5 => current <= wanted,
        _ => false,
    }
}

fn get_service_pack(build: i64) -> u16 {
    SERVICE_PACK_BUILDS.iter().find(|(entry, _)| *entry == build).map_or(0, |(_, service_pack)| *service_pack)
}

/// Get the CT_CTYPE1 flags of a character.
fn get_ctype1(unit: &[u8]) -> u16 {
    const C1_UPPER: u16 = 0x0001;
    const C1_LOWER: u16 = 0x0002;
    const C1_DIGIT: u16 = 0x0004;
    const C1_SPACE: u16 = 0x0008;
    const C1_PUNCT: u16 = 0x0010;
    const C1_CNTRL: u16 = 0x0020;
    const C1_BLANK: u16 = 0x0040;
    const C1_XDIGIT: u16 = 0x0080;
    const C1_ALPHA: u16 = 0x0100;
    const C1_DEFINED: u16 = 0x0200;

    let c = match unit {
        [c, 0] | [c] => *c,
        _ => return C1_DEFINED,
    };
    let flags = match c {
        0 => return C1_CNTRL,
        0x9..=0xD => C1_CNTRL | C1_SPACE,
        0x1..=0x1F | 0x7F => C1_CNTRL,
        b' ' => C1_BLANK | C1_SPACE,
        b'0'..=b'9' => C1_DIGIT | C1_XDIGIT,
        b'A'..=b'F' => C1_UPPER | C1_XDIGIT | C1_ALPHA,
        b'G'..=b'Z' => C1_UPPER | C1_ALPHA,
        b'a'..=b'f' => C1_LOWER | C1_XDIGIT | C1_ALPHA,
        b'g'..=b'z' => C1_LOWER | C1_ALPHA,
        0x21..=0x7E => C1_PUNCT,
        _ => 0,
    };
    flags | C1_DEFINED
}

/// Set the state of an event. Return `false` with the last error set if the handle is not an event.
fn signal_event(emu: &mut WindowsEmulator, handle: u64, signaled: bool) -> Result<bool> {
    let Some(event) = emu.get_handle_object::<Shared<Event>>(handle) else {
        fail!(emu, ERROR_INVALID_HANDLE, false);
    };
    event.borrow_mut().signaled = signaled;
    Ok(true)
}

/// Wait on event objects.
///
/// Threads run one after another, so the wait times out only when the timeout is finite and no queued run is left that
/// could set an event.
fn wait_for_events(
    emu: &mut WindowsEmulator,
    events: &[Shared<Event>],
    wait_all: bool,
    timeout: u64,
) -> Result<u32> {
    let first = if wait_all {
        events.iter().all(|event| event.borrow().signaled).then_some(0)
    } else {
        events.iter().position(|event| event.borrow().signaled)
    };
    if let Some(first) = first {
        let ready = if wait_all { events } else { &events[first..=first] };
        for event in ready {
            let mut event = event.borrow_mut();
            if !event.manual_reset {
                event.signaled = false;
            }
        }
        return Ok(windefs::WAIT_OBJECT_0 + first as u32);
    }
    if timeout != u64::from(u32::MAX) && emu.run_queue.is_empty() {
        advance_clock(emu, timeout)?;
        return Ok(windefs::WAIT_TIMEOUT);
    }
    Ok(windefs::WAIT_OBJECT_0)
}

fn set_process_modified(thread: &Shared<Thread>) {
    if let Some(process) = &thread.borrow().process {
        process.borrow_mut().is_modified = true;
    }
}

/// Fill a range of memory with a byte.
fn fill_memory(emu: &mut WindowsEmulator, address: u64, value: u8, size: u64) -> Result<()> {
    // Do not allocate a buffer for a size that the guest gives and that no memory has.
    let unmapped = get_first_unmapped(emu, address, size);
    let is_mapped = unmapped == address && (size == 0 || emu.get_mem_region(address).is_some());
    let size = if is_mapped { size } else { size.min(unmapped - address + 1) };
    api::mem_write(emu, address, &vec![value; size as usize])
}

/// Get the object of a handle in the table of `process`.
fn get_process_handle_object(
    emu: &WindowsEmulator,
    process: &Shared<Process>,
    handle: u64,
) -> Option<Object> {
    if emu.get_current_process().as_ref() == Some(process) {
        return emu.get_object_from_handle(handle);
    }
    emu.get_pseudo_handle_object(handle).or_else(|| process.borrow().handles.get(handle))
}

fn new_process_handle(emu: &mut WindowsEmulator, process: &Shared<Process>, object: Object) -> u64 {
    if emu.get_current_process().as_ref() == Some(process) {
        return emu.new_handle(object);
    }
    object.with_header(|header| header.ref_cnt += 1);
    process.borrow_mut().handles.new_handle(object)
}

fn close_process_handle(emu: &mut WindowsEmulator, process: &Shared<Process>, handle: u64) {
    if emu.get_current_process().as_ref() == Some(process) {
        emu.close_handle(handle);
    } else if emu.get_pseudo_handle_object(handle).is_none() {
        let object = process.borrow_mut().handles.close(handle);
        if let Some(object) = object {
            emu.dec_ref(&object);
        }
    }
}

/// Whether the main image of the current process can use more than 2 GB of address space.
fn is_large_address_aware(emu: &mut WindowsEmulator) -> Result<bool> {
    let base = emu.get_current_process().map_or(0, |proc| proc.borrow().base);
    if base == 0 || !emu.is_address_valid(base + 0x3C) {
        return Ok(false);
    }
    let characteristics = base + u64::from(read_dword(emu, base + 0x3C)?) + 0x16;
    if !emu.is_address_valid(characteristics) {
        return Ok(false);
    }
    let characteristics = u16::from_le_bytes(emu.mem_read_array(characteristics)?);
    Ok(characteristics & IMAGE_FILE_LARGE_ADDRESS_AWARE != 0)
}

/// Get the number of the atom of a string such as `#123`, or `None` if the string is a name.
fn get_integer_atom(s: &str) -> Option<u64> {
    s.strip_prefix('#')?.parse().ok().filter(|number| *number < ATOM_RESERVED)
}

/// Get the low 64 bits of the quotient of two integers as a double-precision division rounds it, without its fraction.
fn divide_as_double(numerator: u128, denominator: u64) -> u64 {
    const PRECISE_BITS: u32 = 55;
    let denominator = u128::from(denominator);
    let mut quotient = numerator / denominator;
    let mut rest = numerator % denominator;
    let mut shift = 0;
    while rest != 0 && quotient >> PRECISE_BITS == 0 && shift < 128 {
        rest <<= 1;
        quotient = quotient << 1 | u128::from(rest >= denominator);
        rest %= denominator;
        shift += 1;
    }
    let quotient = quotient | u128::from(rest != 0);
    // The rounding can give 2 to the power of 128, which has no set bit in a u128.
    let quotient = quotient as f64 / f64::from(shift).exp2();
    if quotient < 128f64.exp2() { quotient as u128 as u64 } else { 0 }
}

/// Call `proc` for each name, with a buffer of the name and `args`. Stop at a call that returns FALSE.
///
/// The buffer is valid only during the enumeration.
async fn enum_locales(co: &mut Coroutine, cw: usize, proc: u64, names: &[&str], args: &[u64]) -> Result<u32> {
    let size = names.iter().map(|name| name.len()).max().unwrap_or(0) + 1;
    let buf = co.emu().mem_alloc((size * cw) as u64, "api.enum_locales")?;
    let _memory = co.free_on_exit(&[buf]);
    for name in names {
        co.emu().write_mem_string(name, buf, cw)?;
        if co.guest_call(proc, &[&[buf], args].concat()).await as u32 == 0 {
            break;
        }
    }
    Ok(1)
}

/// Get the 8.3 form of a file name, with the number 1 for a long name.
fn get_short_name(name: &str) -> String {
    let name = name.to_uppercase().trim_matches('.').replace('+', "_").replace(' ', "");
    let (stem, extension) = name.rsplit_once('.').unwrap_or((&name, ""));
    let mut short = if count_chars(stem) > 8 { take_chars(stem, 6) + "~1" } else { stem.to_owned() };
    if !extension.is_empty() {
        short.push('.');
        short += &take_chars(extension, 3);
    }
    short
}

/// Read the format of GetDateFormat or GetTimeFormat.
fn read_time_format(
    emu: &mut WindowsEmulator,
    ctx: &ApiContext,
    lpFormat: u64,
    default: &str,
) -> Result<String> {
    if lpFormat == 0 {
        return Ok(default.to_owned());
    }
    let format = emu.read_mem_string(lpFormat, ctx.get_char_width(), 0)?;
    if !format.is_empty() {
        ctx.arg("lpFormat").set_display(&format);
    }
    Ok(format)
}

/// Replace the pictures of a format such as `ddd, dd MMM yyyy`, and remove the quotes around literal text.
///
/// `render` gets the letter of a picture and the number of letters. It returns `None` for a letter that is not a picture.
fn render_time_pictures(format: &str, render: impl Fn(char, usize) -> Option<String>) -> String {
    let mut out = String::new();
    let mut chars = format.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\'' {
            // In quoted text, two quotes are one quote.
            while let Some(c) = chars.next() {
                if c == '\'' && chars.next_if_eq(&'\'').is_none() {
                    break;
                }
                out.push(c);
            }
            continue;
        }
        let mut count = 1;
        while chars.next_if_eq(&c).is_some() {
            count += 1;
        }
        match render(c, count) {
            Some(text) => out += &text,
            None => out.extend(std::iter::repeat_n(c, count)),
        }
    }
    out
}

fn render_date_picture(date: NaiveDate, letter: char, count: usize) -> Option<String> {
    let directive = match (letter, count) {
        ('d', 1) => "%-d",
        ('d', 2) => "%d",
        ('d', 3) => "%a",
        ('d', _) => "%A",
        ('M', 1) => "%-m",
        ('M', 2) => "%m",
        ('M', 3) => "%b",
        ('M', _) => "%B",
        ('y', 1) => "%-y",
        ('y', 2) => "%y",
        ('y', _) => return Some(date.year().to_string()),
        _ => return None,
    };
    Some(date.format(directive).to_string())
}

fn render_time_picture(time: NaiveTime, letter: char, count: usize) -> Option<String> {
    let number = match letter {
        'h' => time.hour12().1,
        'H' => time.hour(),
        'm' => time.minute(),
        's' => time.second(),
        't' => {
            let marker = if time.hour() < 12 { "AM" } else { "PM" };
            return Some(marker[..count.min(2)].to_owned());
        }
        _ => return None,
    };
    Some(if count == 1 { number.to_string() } else { format!("{number:02}") })
}

/// Write the result of GetDateFormat or GetTimeFormat, and return its length with the terminator.
fn write_time_text(
    emu: &mut WindowsEmulator,
    ctx: &ApiContext,
    param: &str,
    text: &str,
    buffer: u64,
    size: u64,
) -> Result<u64> {
    let length = count_chars(text);
    if size == 0 {
        return Ok(length + 1);
    }
    if size <= length {
        fail!(emu, ERROR_INSUFFICIENT_BUFFER, 0);
    }
    emu.write_mem_string(text, buffer, ctx.get_char_width())?;
    ctx.arg(param).set_display(text);
    Ok(length + 1)
}

/// Give the handle of the object with the name `name`, or create a mutex.
fn create_mutex(emu: &mut WindowsEmulator, ctx: &ApiContext, lpName: u64) -> Result<u64> {
    let cw = ctx.get_char_width();
    let name = if lpName != 0 { Some(emu.read_mem_string(lpName, cw, 0)?) } else { None };
    let obj = name.as_deref().and_then(|name| emu.get_object_from_name(name));
    let hnd = if let Some(obj) = obj {
        let hnd = emu.get_object_handle(&obj).unwrap_or(0);
        emu.set_last_error(windefs::ERROR_ALREADY_EXISTS)?;
        hnd
    } else {
        emu.set_last_error(windefs::ERROR_SUCCESS)?;
        emu.create_mutant(name.as_deref().unwrap_or_default())?.0
    };
    ctx.arg("lpName").set_display(name);
    Ok(hnd)
}

pub struct Kernel32;

#[api_handler("kernel32")]
impl Kernel32 {
    #[apihook("GetThreadLocale", argc = 0)]
    fn GetThreadLocale(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(LANG_EN_US)
    }

    /// The handler does not change the thread locale.
    #[apihook("SetThreadLocale", argc = 1)]
    fn SetThreadLocale(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        Ok(true)
    }

    #[apihook("IsValidLocale", argc = 2)]
    fn IsValidLocale(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        Ok(true)
    }

    #[apihook("OutputDebugString", argc = 1)]
    fn OutputDebugString(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<()> {
        let &[lpOutputString] = argv else { unreachable!() };
        let text = emu.read_mem_string(lpOutputString, ctx.get_char_width(), 0)?;
        ctx.arg("lpOutputString").set_display(text);
        Ok(())
    }

    #[apihook("GetThreadTimes", argc = 5)]
    fn GetThreadTimes(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        let &[_hThread, lpCreationTime, _lpExitTime, _lpKernelTime, _lpUserTime] = argv else {
            unreachable!()
        };
        if lpCreationTime != 0 {
            api::mem_write(emu, lpCreationTime, b"\x20\x20\x00\x00")?;
        }
        Ok(true)
    }

    #[apihook("GetProcessTimes", argc = 5)]
    fn GetProcessTimes(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        let &[hProcess, lpCreationTime, lpExitTime, lpKernelTime, lpUserTime] = argv else { unreachable!() };
        let Some(proc) = get_process(emu, hProcess) else { fail!(emu, ERROR_INVALID_HANDLE, false) };
        let creation = if Some(proc) == emu.get_current_process() {
            state(emu).start_time
        } else {
            // Other processes started shortly after boot
            state(emu).boot_time + 50_000_000
        };
        let times = [
            (lpCreationTime, creation as u64),
            (lpExitTime, 0),
            (lpKernelTime, 156250),
            (lpUserTime, 312500),
        ];
        for (ptr, value) in times {
            if ptr != 0 {
                api::write_qword(emu, ptr, value)?;
            }
        }
        Ok(true)
    }

    #[apihook("GetProcessHeap", argc = 0)]
    fn GetProcessHeap(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        match state(emu).heaps.first() {
            Some(heap) => Ok(*heap),
            None => create_heap(emu),
        }
    }

    #[apihook("GetProcessVersion", argc = 1)]
    fn GetProcessVersion(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let ver = &emu.config.system.os_ver;
        Ok((ver.major.unwrap_or(0) << 16 | ver.minor.unwrap_or(0)) as u32)
    }

    #[apihook("DisableThreadLibraryCalls", argc = 1)]
    fn DisableThreadLibraryCalls(
        _emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<bool> {
        Ok(true)
    }

    #[apihook("CreateMutex", argc = 3)]
    fn CreateMutex(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[_lpMutexAttributes, _bInitialOwner, lpName] = argv else { unreachable!() };
        create_mutex(emu, ctx, lpName)
    }

    #[apihook("CreateMutexEx", argc = 4)]
    fn CreateMutexEx(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[_lpMutexAttributes, lpName, _dwFlags, _dwDesiredAccess] = argv else { unreachable!() };
        create_mutex(emu, ctx, lpName)
    }

    #[apihook("LoadLibrary", argc = 1)]
    fn LoadLibrary(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[lpLibFileName] = argv else { unreachable!() };
        let req_lib = emu.read_mem_string(lpLibFileName, ctx.get_char_width(), 0)?;
        let hmod = emu.load_library(winemu::normalize_dll_name(&req_lib))?;
        ctx.arg("lpLibFileName").set_display(req_lib);
        Ok(hmod)
    }

    /// TH32CS_SNAPHEAPLIST is not emulated, so a snapshot never has a heap list.
    #[apihook("CreateToolhelp32Snapshot", argc = 2)]
    fn CreateToolhelp32Snapshot(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[dwFlags, th32ProcessID] = argv else { unreachable!() };
        let has = |flag: u32| dwFlags & u64::from(flag) != 0;
        let mut snapshot = Snapshot::default();
        if has(SNAPSHOT_FLAGS::TH32CS_SNAPTHREAD | SNAPSHOT_FLAGS::TH32CS_SNAPMODULE) {
            let current = current_process(emu)?;
            let proc = if th32ProcessID == 0 || th32ProcessID == u64::from(current.borrow().pid()) {
                Some(current.clone())
            } else {
                let mut processes = emu.get_processes().iter();
                processes.find(|proc| u64::from(proc.borrow().pid()) == th32ProcessID).cloned()
            };
            // Windows ignores the PID of a snapshot without a module list
            if proc.is_none() && has(SNAPSHOT_FLAGS::TH32CS_SNAPMODULE) {
                fail!(emu, ERROR_INVALID_PARAMETER, get_max_int(emu));
            }
            let proc = proc.unwrap_or(current);
            snapshot.pid = proc.borrow().pid();
            if has(SNAPSHOT_FLAGS::TH32CS_SNAPTHREAD) {
                snapshot.thread_owner = Some(proc);
            }
            if has(SNAPSHOT_FLAGS::TH32CS_SNAPMODULE) {
                snapshot.modules = emu.get_peb_modules();
            }
        }
        snapshot.has_processes = has(SNAPSHOT_FLAGS::TH32CS_SNAPPROCESS);
        let hnd = emu.new_handle(Shared::new(snapshot));
        ctx.arg("dwFlags").set_display(decode(&SNAPSHOT_FLAGS::TABLE, dwFlags));
        Ok(hnd)
    }

    #[apihook("Process32First", argc = 2)]
    fn Process32First(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<bool> {
        enum_process(emu, argv, ctx, true)
    }

    #[apihook("Process32Next", argc = 2)]
    fn Process32Next(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<bool> {
        enum_process(emu, argv, ctx, false)
    }

    #[apihook("Thread32First", argc = 2)]
    fn Thread32First(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        enum_thread(emu, argv, true)
    }

    #[apihook("Thread32Next", argc = 2)]
    fn Thread32Next(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        enum_thread(emu, argv, false)
    }

    #[apihook("Module32First", argc = 2)]
    fn Module32First(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<bool> {
        enum_module(emu, argv, ctx, true)
    }

    #[apihook("Module32Next", argc = 2)]
    fn Module32Next(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<bool> {
        enum_module(emu, argv, ctx, false)
    }

    #[apihook("OpenProcess", argc = 3)]
    fn OpenProcess(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[_dwDesiredAccess, _bInheritHandle, dwProcessId] = argv else { unreachable!() };
        let hnd = u32::try_from(dwProcessId).map_or(0, |pid| emu.open_process(pid));
        if hnd == 0 {
            fail!(emu, ERROR_INVALID_PARAMETER, 0);
        }
        emu.set_last_error(windefs::ERROR_SUCCESS)?;
        Ok(hnd)
    }

    #[apihook("OpenMutex", argc = 3)]
    fn OpenMutex(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[_dwDesiredAccess, _bInheritHandle, lpName] = argv else { unreachable!() };
        open_named_object(emu, ctx, lpName)
    }

    #[apihook("TerminateProcess", argc = 2)]
    fn TerminateProcess(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        let &[hProcess, _uExitCode] = argv else { unreachable!() };
        let Some(proc) = get_process(emu, hProcess) else { fail!(emu, ERROR_INVALID_HANDLE, false) };
        if emu.get_current_process().as_ref() == Some(&proc) {
            emu.exit_process()?;
        } else {
            emu.kill_process(&proc);
        }
        Ok(true)
    }

    #[apihook("FreeLibraryAndExitThread", argc = 2)]
    fn FreeLibraryAndExitThread(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        let &[_hLibModule, dwExitCode] = argv else { unreachable!() };
        current_thread(emu)?.borrow_mut().exit_code = Some(dwExitCode);
        emu.exit_process()
    }

    #[apihook("ExitThread", argc = 1)]
    fn ExitThread(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        let &[dwExitCode] = argv else { unreachable!() };
        current_thread(emu)?.borrow_mut().exit_code = Some(dwExitCode);
        emu.exit_process()
    }

    #[apihook("WinExec", argc = 2)]
    fn WinExec(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[lpCmdLine, _uCmdShow] = argv else { unreachable!() };
        if lpCmdLine == 0 {
            return Ok(1);
        }
        let cmd = emu.read_mem_string(lpCmdLine, 1, 0)?;
        ctx.arg("lpCmdLine").set_display(&cmd);
        let proc = match emu.create_process("", &cmd, true, "") {
            Err(EmuError::IsADirectory(_)) => return Ok(windefs::ERROR_ACCESS_DENIED),
            Err(EmuError::FileSystem(_)) => return Ok(windefs::ERROR_FILE_NOT_FOUND),
            proc => proc?,
        };
        api::record_process_event(emu, &proc, EventType::ProcessCreate, Default::default())?;
        Ok(32)
    }

    #[apihook("LoadLibraryEx", argc = 3)]
    fn LoadLibraryEx(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        const FLAGS: &[(u64, &str)] = &[
            (0x1, "DONT_RESOLVE_DLL_REFERENCES"),
            (0x10, "LOAD_IGNORE_CODE_AUTHZ_LEVEL"),
            (0x2, "LOAD_LIBRARY_AS_DATAFILE"),
            (0x40, "LOAD_LIBRARY_AS_DATAFILE_EXCLUSIVE"),
            (0x20, "LOAD_LIBRARY_AS_IMAGE_RESOURCE"),
            (0x200, "LOAD_LIBRARY_SEARCH_APPLICATION_DIR"),
            (0x1000, "LOAD_LIBRARY_SEARCH_DEFAULT_DIRS"),
            (0x100, "LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR"),
            (0x800, "LOAD_LIBRARY_SEARCH_SYSTEM32"),
            (0x400, "LOAD_LIBRARY_SEARCH_USER_DIRS"),
            (0x8, "LOAD_WITH_ALTERED_SEARCH_PATH"),
        ];
        let &[lpLibFileName, _hFile, dwFlags] = argv else { unreachable!() };
        let req_lib = emu.read_mem_string(lpLibFileName, ctx.get_char_width(), 0)?;
        let hmod = emu.load_library(winemu::normalize_dll_name(&req_lib))?;
        let pretty_flags: Vec<&str> =
            FLAGS.iter().filter(|(bit, _)| dwFlags & bit != 0).map(|(_, name)| *name).collect();
        ctx.arg("lpLibFileName").set_display(req_lib);
        ctx.arg("dwFlags").set_display(pretty_flags.join(" | "));
        if hmod == 0 {
            emu.set_last_error(windefs::ERROR_MOD_NOT_FOUND)?;
        }
        Ok(hmod)
    }

    #[apihook("CreateProcessInternal", argc = 12)]
    fn CreateProcessInternal(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        // Args are the same as CreateProcess except for argv[0] and argv[-1]
        let argv = &argv[1..11];
        let rv = Self::CreateProcess(emu, argv, ctx)?;
        let (app, cmd, flags) = (argv[0], argv[1], argv[5]);
        let cw = ctx.get_char_width();
        if app != 0 {
            ctx.args.at(1).set_display(emu.read_mem_string(app, cw, 0)?);
        }
        if cmd != 0 {
            ctx.args.at(2).set_display(emu.read_mem_string(cmd, cw, 0)?);
        }
        ctx.args.at(6).set_display(decode(&PROCESS_CREATION_FLAGS::TABLE, flags));
        Ok(rv)
    }

    #[apihook("CreateProcess", argc = 10)]
    fn CreateProcess(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[
            lpApplicationName,
            lpCommandLine,
            _lpProcessAttributes,
            _lpThreadAttributes,
            _bInheritHandles,
            dwCreationFlags,
            _lpEnvironment,
            lpCurrentDirectory,
            _lpStartupInfo,
            lpProcessInformation,
        ] = argv
        else {
            unreachable!()
        };
        let cw = ctx.get_char_width();
        let mut appstr = String::new();
        let mut cdstr = String::new();
        if lpApplicationName != 0 {
            appstr = emu.read_mem_string(lpApplicationName, cw, 0)?;
            ctx.arg("lpApplicationName").set_display(&appstr);
        }
        let mut cmdstr = appstr.clone();
        if lpCommandLine != 0 {
            cmdstr = emu.read_mem_string(lpCommandLine, cw, 0)?;
            ctx.arg("lpCommandLine").set_display(&cmdstr);
        }
        if lpCurrentDirectory != 0 {
            cdstr = emu.read_mem_string(lpCurrentDirectory, cw, 0)?;
            ctx.arg("lpCurrentDirectory").set_display(&cdstr);
        }
        ctx.arg("dwCreationFlags").set_display(decode(&PROCESS_CREATION_FLAGS::TABLE, dwCreationFlags));

        let proc = match emu.create_process(&appstr, &cmdstr, true, &cdstr) {
            Err(EmuError::IsADirectory(_)) => fail!(emu, ERROR_ACCESS_DENIED, 0),
            Err(EmuError::FileSystem(_)) => fail!(emu, ERROR_FILE_NOT_FOUND, 0),
            proc => proc?,
        };
        let proc_hnd = emu.get_object_handle(&proc.clone().into()).unwrap_or(0);
        let thread = proc.borrow().threads[0].clone();
        let thread_hnd = emu.get_object_handle(&thread.clone().into()).unwrap_or(0);
        if dwCreationFlags & u64::from(PROCESS_CREATION_FLAGS::CREATE_SUSPENDED) != 0 {
            thread.borrow_mut().suspend_count = 1;
        }

        let mut pi = k32defs::PROCESS_INFORMATION::new(emu.get_ptr_size());
        emu.mem_cast(&mut pi, lpProcessInformation)?;
        pi.hProcess = proc_hnd;
        pi.hThread = thread_hnd;
        pi.dwProcessId = proc.borrow().id;
        pi.dwThreadId = thread.borrow().tid;
        api::mem_write(emu, lpProcessInformation, &pi.get_bytes())?;

        api::record_process_event(emu, &proc, EventType::ProcessCreate, Default::default())?;
        Ok(1)
    }

    #[apihook("VirtualAlloc", argc = 4)]
    fn VirtualAlloc(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[lpAddress, dwSize, flAllocationType, flProtect] = argv else { unreachable!() };
        ctx.arg("flProtect").set_display(decode(&PAGE_PROTECTION_FLAGS::TABLE, flProtect));
        let proc = emu.get_current_process();
        let (status, buf, _) = api::allocate_virtual_memory(
            emu,
            proc.as_ref(),
            lpAddress,
            dwSize,
            flAllocationType,
            flProtect,
            "api.VirtualAlloc",
        )?;
        if status != ddk::STATUS_SUCCESS {
            emu.set_last_error(get_virtual_alloc_error(status))?;
            return Ok(0);
        }
        // Some x64 samples expect the address of the new memory in the first slot of the register backup on the
        // stack, where the Windows API writes it.
        if emu.is_x64() {
            let sp = emu.get_stack_ptr();
            api::write_qword(emu, sp.wrapping_add(8), buf)?;
        }
        Ok(buf)
    }

    /// All processes share one address space. When the target is another process and memory that is not memory of the
    /// target uses the range at lpAddress, for example the image of the caller, the allocation goes to the next free
    /// range. On Windows, that range is free in the target, so the call returns lpAddress.
    #[apihook("VirtualAllocEx", argc = 5)]
    fn VirtualAllocEx(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[hProcess, lpAddress, dwSize, flAllocationType, flProtect] = argv else { unreachable!() };
        let flProtect = flProtect & 0xFFFFFFFF;
        let Some(obj) = get_process(emu, hProcess) else { fail!(emu, ERROR_INVALID_HANDLE, 0) };
        let proc_path = obj.borrow().path.clone();
        ctx.arg("hProcess").set_display(&proc_path);
        ctx.arg("flProtect").set_display(decode(&PAGE_PROTECTION_FLAGS::TABLE, flProtect));
        let tag = format!(
            "api.VirtualAllocEx.{}.{}",
            winpath::basename(&proc_path).replace('.', "_"),
            obj.borrow().pid()
        );
        let (status, buf, _) = api::allocate_virtual_memory(
            emu,
            Some(&obj),
            lpAddress,
            dwSize,
            flAllocationType,
            flProtect,
            &tag,
        )?;
        if status != ddk::STATUS_SUCCESS {
            emu.set_last_error(get_virtual_alloc_error(status))?;
            return Ok(0);
        }
        Ok(buf)
    }

    #[apihook("WriteProcessMemory", argc = 5)]
    fn WriteProcessMemory(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<bool> {
        let &[hProcess, lpBaseAddress, lpBuffer, nSize, lpNumberOfBytesWritten] = argv else {
            unreachable!()
        };
        let Some(obj) = get_process(emu, hProcess) else { fail!(emu, ERROR_INVALID_HANDLE, false) };
        ctx.arg("hProcess").set_display(&obj.borrow().path);

        let mut data = Vec::new();
        let is_valid = lpBuffer != 0 && lpBaseAddress != 0;
        if is_valid {
            data = emu.mem_read(lpBuffer, nSize as usize)?;
            api::mem_write(emu, lpBaseAddress, &data)?;
            if lpNumberOfBytesWritten != 0 {
                api::write_ptr(emu, lpNumberOfBytesWritten, data.len() as u64)?;
            }
            obj.borrow_mut().is_modified = true;
            emu.set_last_error(windefs::ERROR_SUCCESS)?;
        } else {
            emu.set_last_error(windefs::ERROR_INVALID_PARAMETER)?;
        }
        let details = ProcessEventDetails {
            base: Some(lpBaseAddress),
            size: Some(nSize),
            data: Some(&data),
            ..Default::default()
        };
        api::record_process_event(emu, &obj, EventType::MemWrite, details)?;
        Ok(is_valid)
    }

    #[apihook("ReadProcessMemory", argc = 5)]
    fn ReadProcessMemory(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<bool> {
        let &[hProcess, lpBaseAddress, lpBuffer, nSize, lpNumberOfBytesRead] = argv else { unreachable!() };
        let Some(obj) = get_process(emu, hProcess) else { fail!(emu, ERROR_INVALID_HANDLE, false) };
        ctx.arg("hProcess").set_display(&obj.borrow().path);

        let mut data = Vec::new();
        let is_valid = lpBuffer != 0 && lpBaseAddress != 0;
        if is_valid {
            data = match emu.mem_read(lpBaseAddress, nSize as usize) {
                Ok(data) => data,
                Err(_) => fail!(emu, ERROR_ACCESS_DENIED, false),
            };
            api::mem_write(emu, lpBuffer, &data)?;
            if lpNumberOfBytesRead != 0 {
                api::write_ptr(emu, lpNumberOfBytesRead, data.len() as u64)?;
            }
            emu.set_last_error(windefs::ERROR_SUCCESS)?;
        } else {
            emu.set_last_error(windefs::ERROR_INVALID_PARAMETER)?;
        }
        let details = ProcessEventDetails {
            base: Some(lpBaseAddress),
            size: Some(nSize),
            data: Some(&data),
            ..Default::default()
        };
        api::record_process_event(emu, &obj, EventType::MemRead, details)?;
        Ok(is_valid)
    }

    #[apihook("CreateRemoteThread", argc = 7)]
    fn CreateRemoteThread(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[
            hProcess,
            _lpThreadAttributes,
            _dwStackSize,
            lpStartAddress,
            lpParameter,
            _dwCreationFlags,
            lpThreadId,
        ] = argv
        else {
            unreachable!()
        };
        let is_remote = hProcess != get_max_int(emu);
        let Some(proc_obj) = get_process(emu, hProcess) else { fail!(emu, ERROR_INVALID_HANDLE, 0) };
        let path = proc_obj.borrow().path.clone();
        ctx.arg("hProcess").set_display(&path);
        let run_name = is_remote.then(|| winpath::basename(&path));
        let evt_type = if is_remote { EventType::ThreadInject } else { EventType::ThreadCreate };
        start_thread(emu, &proc_obj, lpStartAddress, lpParameter, lpThreadId, run_name, false, evt_type)
    }

    #[apihook("CreateThread", argc = 6)]
    fn CreateThread(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[_lpThreadAttributes, _dwStackSize, lpStartAddress, lpParameter, dwCreationFlags, lpThreadId] =
            argv
        else {
            unreachable!()
        };
        let proc_obj = current_process(emu)?;
        ctx.arg("dwCreationFlags").set_display(decode(&THREAD_CREATION_FLAGS::TABLE, dwCreationFlags));
        let is_suspended = dwCreationFlags & u64::from(THREAD_CREATION_FLAGS::THREAD_CREATE_SUSPENDED) != 0;
        let evt_type = EventType::ThreadCreate;
        start_thread(emu, &proc_obj, lpStartAddress, lpParameter, lpThreadId, None, is_suspended, evt_type)
    }

    #[apihook("ResumeThread", argc = 1)]
    fn ResumeThread(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[hThread] = argv else { unreachable!() };
        let Some(obj) = get_thread(emu, hThread) else { fail!(emu, ERROR_INVALID_HANDLE, u32::MAX) };
        emu.resume_thread(&obj)
    }

    /// The current thread does not stop. The current run continues, and only a queued run of another thread waits for a
    /// resume.
    #[apihook("SuspendThread", argc = 1)]
    fn SuspendThread(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[hThread] = argv else { unreachable!() };
        let Some(obj) = get_thread(emu, hThread) else { fail!(emu, ERROR_INVALID_HANDLE, u32::MAX) };
        Ok(emu.suspend_thread(&obj))
    }

    /// The queued run of the thread still runs.
    #[apihook("TerminateThread", argc = 2)]
    fn TerminateThread(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        let &[hThread, _dwExitCode] = argv else { unreachable!() };
        if get_thread(emu, hThread).is_none() {
            fail!(emu, ERROR_INVALID_HANDLE, false);
        }
        Ok(true)
    }

    #[apihook("GetThreadId", argc = 1)]
    fn GetThreadId(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[Thread] = argv else { unreachable!() };
        let Some(obj) = get_thread(emu, Thread) else { fail!(emu, ERROR_INVALID_HANDLE, 0) };
        Ok(obj.borrow().id)
    }

    #[apihook("GetProcessId", argc = 1)]
    fn GetProcessId(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[Process] = argv else { unreachable!() };
        let Some(proc) = get_process(emu, Process) else { fail!(emu, ERROR_INVALID_HANDLE, 0) };
        Ok(proc.borrow().id)
    }

    #[apihook("GetProcessIdOfThread", argc = 1)]
    fn GetProcessIdOfThread(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[Thread] = argv else { unreachable!() };
        let Some(thread) = get_thread(emu, Thread) else { fail!(emu, ERROR_INVALID_HANDLE, 0) };
        let process = thread.borrow().process.clone();
        let process = process.map_or_else(|| current_process(emu), Ok)?;
        Ok(process.borrow().id)
    }

    #[apihook("VirtualQuery", argc = 3)]
    fn VirtualQuery(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<usize> {
        let &[lpAddress, lpBuffer, dwLength] = argv else { unreachable!() };
        let mut mbi = k32defs::MEMORY_BASIC_INFORMATION::new(emu.get_ptr_size());
        if mbi.sizeof() as u64 > dwLength || lpBuffer == 0 {
            fail!(emu, ERROR_INVALID_PARAMETER, 0);
        }
        if let Some(map) = emu.get_address_map(lpAddress) {
            let map = map.borrow();
            let region = emu.get_mem_region(lpAddress);
            (mbi.BaseAddress, mbi.RegionSize) = region.map_or((map.base, map.size), |region| {
                (region.begin, region.end.wrapping_add(1).wrapping_sub(region.begin))
            });
            mbi.AllocationBase = map.base;
            let Some(prot) = map.prot else {
                bail!(Value, "unsupported operand type(s) for &: 'NoneType' and 'int'")
            };
            mbi.AllocationProtect = api::emu_perms_to_win_perms(prot);
            mbi.State = windefs::MEM_COMMIT;
            mbi.Protect = api::get_page_protection(emu, lpAddress);
        } else {
            let page = lpAddress & !0xFFF;
            mbi.BaseAddress = page;
            if let Some(reserve) = emu.get_reserve_map(lpAddress) {
                let reserve = reserve.borrow();
                mbi.AllocationBase = reserve.base;
                mbi.RegionSize = reserve.base + reserve.size - page;
                mbi.State = windefs::MEM_RESERVE;
            } else {
                let mut end = get_max_application_address(emu) + 1;
                if lpAddress >= end {
                    fail!(emu, ERROR_INVALID_PARAMETER, 0);
                }
                for map in emu.get_mem_maps().iter().chain(&emu.memory.mem_reserves) {
                    let base = map.borrow().base;
                    if page < base && base < end {
                        end = base;
                    }
                }
                mbi.RegionSize = end - page;
                mbi.State = windefs::MEM_FREE;
                mbi.Protect = PAGE_PROTECTION_FLAGS::PAGE_NOACCESS;
            }
        }
        api::mem_write(emu, lpBuffer, &mbi.get_bytes())?;
        Ok(mbi.sizeof())
    }

    #[apihook("VirtualQueryEx", argc = 4)]
    fn VirtualQueryEx(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<usize> {
        let Some(proc_obj) = get_process(emu, argv[0]) else { fail!(emu, ERROR_INVALID_HANDLE, 0) };
        ctx.arg("hProcess").set_display(&proc_obj.borrow().path);
        Self::VirtualQuery(emu, &argv[1..], ctx)
    }

    #[apihook("VirtualProtect", argc = 4)]
    fn VirtualProtect(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[lpAddress, dwSize, flNewProtect, lpflOldProtect] = argv else { unreachable!() };
        let proc = emu.get_current_process();
        virtual_protect(emu, proc.as_ref(), lpAddress, dwSize, flNewProtect, lpflOldProtect)
    }

    #[apihook("VirtualProtectEx", argc = 5)]
    fn VirtualProtectEx(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[hProcess, lpAddress, dwSize, flNewProtect, lpflOldProtect] = argv else { unreachable!() };
        let Some(proc_obj) = get_process(emu, hProcess) else { fail!(emu, ERROR_INVALID_HANDLE, 0) };
        ctx.arg("flNewProtect").set_display(decode(&PAGE_PROTECTION_FLAGS::TABLE, flNewProtect));
        virtual_protect(emu, Some(&proc_obj), lpAddress, dwSize, flNewProtect, lpflOldProtect)
    }

    /// The handler marks the region as free for the report, but does not unmap it, and always returns success.
    #[apihook("VirtualFree", argc = 3)]
    fn VirtualFree(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        let &[lpAddress, dwSize, _dwFreeType] = argv else { unreachable!() };
        let map = emu.get_mem_maps().iter().find(|map| map.borrow().base == lpAddress).cloned();
        if let Some(map) = map {
            map.borrow_mut().free = true;
            let size = if dwSize != 0 { dwSize } else { map.borrow().size };
            emu.clear_guard_pages(lpAddress, size);
            if let Some(proc) = emu.get_current_process() {
                let details =
                    ProcessEventDetails { base: Some(lpAddress), size: Some(size), ..Default::default() };
                api::record_process_event(emu, &proc, EventType::MemFree, details)?;
            }
        }
        Ok(true)
    }

    #[apihook("GetCurrentProcess", argc = 0)]
    fn GetCurrentProcess(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Ok(get_max_int(emu))
    }

    #[apihook("GetVersion", argc = 0)]
    fn GetVersion(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let ver = &emu.config.system.os_ver;
        let (build, major, minor) = (ver.build.unwrap_or(0), ver.major.unwrap_or(0), ver.minor.unwrap_or(0));
        Ok((build << 16 | minor << 8 | major) as u32)
    }

    #[apihook("GetLastError", argc = 0)]
    fn GetLastError(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        emu.get_last_error()
    }

    #[apihook("SetLastError", argc = 1)]
    fn SetLastError(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        let &[dwErrCode] = argv else { unreachable!() };
        emu.set_last_error(dwErrCode as u32)
    }

    #[apihook("FormatMessage", argc = 7)]
    fn FormatMessage(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[dwFlags, lpSource, dwMessageId, _dwLanguageId, lpBuffer, nSize, Arguments] = argv else {
            unreachable!()
        };
        let cw = ctx.get_char_width();
        let has = |flag: u32| dwFlags & u64::from(flag) != 0;
        let mut messages = k32defs::SYSTEM_MESSAGES.iter();
        let message = messages.find(|(id, _)| u64::from(*id) == dwMessageId);
        let text = if has(k32defs::FORMAT_MESSAGE_FROM_STRING) {
            emu.read_mem_string(lpSource, cw, 0)?
        } else if has(k32defs::FORMAT_MESSAGE_FROM_SYSTEM)
            && let Some((_, text)) = message
        {
            (*text).to_owned()
        } else {
            fail!(emu, ERROR_MR_MID_NOT_FOUND, 0);
        };
        let Some(msg) = expand_message(emu, &text, dwFlags, Arguments, cw)? else {
            fail!(emu, ERROR_INVALID_PARAMETER, 0);
        };
        let data = encode_terminated(&msg, cw)?;
        let count = (data.len() / cw - 1) as u64;
        if has(k32defs::FORMAT_MESSAGE_ALLOCATE_BUFFER) {
            let size = nSize.saturating_mul(cw as u64).max(data.len() as u64);
            let buf = emu.heap_alloc(size, "LocalAlloc")?;
            api::mem_write(emu, buf, &data)?;
            api::write_ptr(emu, lpBuffer, buf)?;
        } else if count >= nSize {
            fail!(emu, ERROR_INSUFFICIENT_BUFFER, 0);
        } else {
            api::mem_write(emu, lpBuffer, &data)?;
        }
        Ok(count)
    }

    #[apihook("SetHandleInformation", argc = 3)]
    fn SetHandleInformation(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        Ok(true)
    }

    #[apihook("GetHandleInformation", argc = 2)]
    fn GetHandleInformation(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        Ok(true)
    }

    #[apihook("ExitProcess", argc = 1)]
    fn ExitProcess(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        emu.exit_process()?;
        Ok(0)
    }

    #[apihook("SystemTimeToTzSpecificLocalTime", argc = 3)]
    fn SystemTimeToTzSpecificLocalTime(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        let &[lpTimeZoneInformation, lpUniversalTime, lpLocalTime] = argv else { unreachable!() };
        shift_system_time(emu, lpTimeZoneInformation, lpUniversalTime, lpLocalTime, -1)
    }

    #[apihook("TzSpecificLocalTimeToSystemTime", argc = 3)]
    fn TzSpecificLocalTimeToSystemTime(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        let &[lpTimeZoneInformation, lpLocalTime, lpUniversalTime] = argv else { unreachable!() };
        shift_system_time(emu, lpTimeZoneInformation, lpLocalTime, lpUniversalTime, 1)
    }

    #[apihook("FileTimeToSystemTime", argc = 2)]
    fn FileTimeToSystemTime(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        let &[lpFileTime, lpSystemTime] = argv else { unreachable!() };
        let quad = emu.read_u64(lpFileTime)?;
        if let Ok(st) = get_system_time_struct(emu, quad)
            && lpSystemTime != 0
        {
            api::mem_write(emu, lpSystemTime, &st.get_bytes())?;
        }
        Ok(true)
    }

    #[apihook("GetSystemTimeAsFileTime", argc = 1)]
    fn GetSystemTimeAsFileTime(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        let &[lpSystemTimeAsFileTime] = argv else { unreachable!() };
        let timestamp = get_system_time(emu)?;
        api::write_qword(emu, lpSystemTimeAsFileTime, timestamp)
    }

    #[apihook("SystemTimeToFileTime", argc = 2)]
    fn SystemTimeToFileTime(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        let &[lpSystemTime, lpFileTime] = argv else { unreachable!() };
        let mut st = k32defs::SYSTEMTIME::new(emu.get_ptr_size());
        emu.mem_cast(&mut st, lpSystemTime)?;
        let Some(dt) = get_datetime(&st) else {
            fail!(emu, ERROR_INVALID_PARAMETER, false);
        };
        api::write_qword(emu, lpFileTime, winemu::get_filetime(&dt) as u64)?;
        Ok(true)
    }

    #[apihook("SetThreadErrorMode", argc = 2)]
    fn SetThreadErrorMode(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        Ok(true)
    }

    #[apihook("SetDefaultDllDirectories", argc = 1)]
    fn SetDefaultDllDirectories(
        _emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<bool> {
        Ok(true)
    }

    #[apihook("SetConsoleTitle", argc = 1)]
    fn SetConsoleTitle(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<bool> {
        let &[lpConsoleTitle] = argv else { unreachable!() };
        if lpConsoleTitle != 0 {
            let title = emu.read_mem_string(lpConsoleTitle, ctx.get_char_width(), 0)?;
            ctx.arg("lpConsoleTitle").set_display(title);
        }
        Ok(true)
    }

    /// The time zone that GetTimeZoneInformation reports has no bias.
    #[apihook("GetLocalTime", argc = 1)]
    fn GetLocalTime(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<()> {
        Self::GetSystemTime(emu, argv, ctx)
    }

    #[apihook("GetSystemTime", argc = 1)]
    fn GetSystemTime(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        let &[lpSystemTime] = argv else { unreachable!() };
        let time = get_system_time(emu)?;
        let st = get_system_time_struct(emu, time)?;
        api::mem_write(emu, lpSystemTime, &st.get_bytes())
    }

    #[apihook("GetTimeZoneInformation", argc = 1)]
    fn GetTimeZoneInformation(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[lpTimeZoneInformation] = argv else { unreachable!() };
        if lpTimeZoneInformation != 0 {
            api::mem_write(emu, lpTimeZoneInformation, &[0; 168])?;
        }
        Ok(0)
    }

    #[apihook("GetCurrentThreadId", argc = 0)]
    fn GetCurrentThreadId(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(current_thread(emu)?.borrow().id)
    }

    #[apihook("GetCurrentProcessId", argc = 0)]
    fn GetCurrentProcessId(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(current_process(emu)?.borrow().id)
    }

    /// The processor does not have all features. For example, PF_FLOATING_POINT_PRECISION_ERRATA is an error of the
    /// first Pentium processors, and malware uses it to find an emulator.
    #[apihook("IsProcessorFeaturePresent", argc = 1, conv = e_arch::CALL_CONV_STDCALL)]
    fn IsProcessorFeaturePresent(_emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<bool> {
        const FEATURES: [(&str, bool); 42] = [
            ("PF_FLOATING_POINT_PRECISION_ERRATA", false),
            ("PF_FLOATING_POINT_EMULATED", false),
            ("PF_COMPARE_EXCHANGE_DOUBLE", true),
            ("PF_MMX_INSTRUCTIONS_AVAILABLE", true),
            ("PF_PPC_MOVEMEM_64BIT_OK", false),
            ("PF_ALPHA_BYTE_INSTRUCTIONS", false),
            ("PF_XMMI_INSTRUCTIONS_AVAILABLE", true),
            ("PF_3DNOW_INSTRUCTIONS_AVAILABLE", false),
            ("PF_RDTSC_INSTRUCTION_AVAILABLE", true),
            ("PF_PAE_ENABLED", true),
            ("PF_XMMI64_INSTRUCTIONS_AVAILABLE", true),
            ("PF_SSE_DAZ_MODE_AVAILABLE", false),
            ("PF_NX_ENABLED", true),
            ("PF_SSE3_INSTRUCTIONS_AVAILABLE", true),
            ("PF_COMPARE_EXCHANGE128", true),
            ("PF_COMPARE64_EXCHANGE128", false),
            ("PF_CHANNELS_ENABLED", false),
            ("PF_XSAVE_ENABLED", true),
            ("PF_ARM_VFP_32_REGISTERS_AVAILABLE", false),
            ("PF_ARM_NEON_INSTRUCTIONS_AVAILABLE", false),
            ("PF_SECOND_LEVEL_ADDRESS_TRANSLATION", false),
            ("PF_VIRT_FIRMWARE_ENABLED", true),
            ("PF_RDWRFSGSBASE_AVAILABLE", true),
            ("PF_FASTFAIL_AVAILABLE", true),
            ("PF_ARM_DIVIDE_INSTRUCTION_AVAILABLE", false),
            ("PF_ARM_64BIT_LOADSTORE_ATOMIC", false),
            ("PF_ARM_EXTERNAL_CACHE_AVAILABLE", false),
            ("PF_ARM_FMAC_INSTRUCTIONS_AVAILABLE", false),
            ("PF_RDRAND_INSTRUCTION_AVAILABLE", true),
            ("PF_ARM_V8_INSTRUCTIONS_AVAILABLE", false),
            ("PF_ARM_V8_CRYPTO_INSTRUCTIONS_AVAILABLE", false),
            ("PF_ARM_V8_CRC32_INSTRUCTIONS_AVAILABLE", false),
            ("PF_RDTSCP_INSTRUCTION_AVAILABLE", true),
            ("PF_RDPID_INSTRUCTION_AVAILABLE", false),
            ("PF_ARM_V81_ATOMIC_INSTRUCTIONS_AVAILABLE", false),
            ("PF_MONITORX_INSTRUCTION_AVAILABLE", false),
            ("PF_SSSE3_INSTRUCTIONS_AVAILABLE", true),
            ("PF_SSE4_1_INSTRUCTIONS_AVAILABLE", true),
            ("PF_SSE4_2_INSTRUCTIONS_AVAILABLE", true),
            ("PF_AVX_INSTRUCTIONS_AVAILABLE", false),
            ("PF_AVX2_INSTRUCTIONS_AVAILABLE", false),
            ("PF_AVX512F_INSTRUCTIONS_AVAILABLE", false),
        ];
        let &[ProcessorFeature] = argv else { unreachable!() };
        let feature = usize::try_from(ProcessorFeature).ok().and_then(|index| FEATURES.get(index));
        let Some((name, is_present)) = feature else { return Ok(false) };
        ctx.arg("ProcessorFeature").set_display(*name);
        Ok(*is_present)
    }

    #[apihook("lstrcmpi", argc = 2)]
    fn lstrcmpi(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<i32> {
        compare_strings(emu, argv, ctx, Fold::LinguisticIgnoreCase)
    }

    #[apihook("lstrcmp", argc = 2)]
    fn lstrcmp(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<i32> {
        compare_strings(emu, argv, ctx, Fold::Linguistic)
    }

    #[apihook("CompareStringOrdinal", argc = 5)]
    fn CompareStringOrdinal(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<i32> {
        let &[lpString1, cchCount1, lpString2, cchCount2, bIgnoreCase] = argv else { unreachable!() };
        let mut texts = Vec::new();
        for (i, (ptr, count)) in [(lpString1, cchCount1), (lpString2, cchCount2)].into_iter().enumerate() {
            let Some(count) = get_string_count(ptr, count) else { fail!(emu, ERROR_INVALID_PARAMETER, 0) };
            let mut units = Vec::new();
            if let Ok(count) = usize::try_from(count) {
                let data = emu.mem_read(ptr, 2 * count)?;
                units.extend(data.chunks_exact(2).map(|unit| u16::from_le_bytes([unit[0], unit[1]])));
            } else {
                loop {
                    let address = ptr.wrapping_add(2 * units.len() as u64);
                    match u16::from_le_bytes(emu.mem_read_array(address)?) {
                        0 => break,
                        unit => units.push(unit),
                    }
                }
            }
            ctx.args.at(2 * i).set_display(String::from_utf16_lossy(&units));
            if bIgnoreCase != 0 {
                for unit in &mut units {
                    *unit = char::from_u32((*unit).into()).map_or(*unit, |c| u32::from(fold_upper(c)) as u16);
                }
            }
            texts.push(units);
        }
        Ok(2 + texts[0].cmp(&texts[1]) as i32)
    }

    #[apihook("CompareString", argc = 6)]
    fn CompareString(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<i32> {
        compare_locale_strings(emu, &argv[1..6], ctx.get_char_width(), ctx)
    }

    #[apihook("CompareStringEx", argc = 9)]
    fn CompareStringEx(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<i32> {
        compare_locale_strings(emu, &argv[1..6], 2, ctx)
    }

    #[apihook("PathCchRemoveFileSpec", argc = 2)]
    fn PathCchRemoveFileSpec(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[pszPath, cchPath] = argv else { unreachable!() };
        if pszPath == 0 || cchPath > PATHCCH_MAX_CCH {
            return Ok(windefs::E_INVALIDARG);
        }
        let path = emu.read_mem_string(pszPath, 2, 0)?;
        let Some(path) = shlwapi::get_path_without_file_spec(&path) else { return Ok(comdefs::S_FALSE) };
        emu.write_mem_string(&path, pszPath, 2)?;
        Ok(windefs::S_OK)
    }

    /// Return synthetic DOS device mappings as an ANSI or wide MULTI_SZ.
    #[apihook("QueryDosDevice", argc = 3)]
    fn QueryDosDevice(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[lpDeviceName, lpTargetPath, ucchMax] = argv else { unreachable!() };
        let width = ctx.get_char_width();
        if lpTargetPath == 0 {
            fail!(emu, ERROR_INVALID_PARAMETER, 0);
        }
        let mut text = "C:";
        if lpDeviceName != 0 {
            if emu.read_mem_string(lpDeviceName, width, 0)?.to_uppercase() != "C:" {
                fail!(emu, ERROR_FILE_NOT_FOUND, 0);
            }
            text = "\\Device\\HarddiskVolume1";
        }
        let encoded = api::encode_string(&format!("{text}\0\0"), width)?;
        let characters = (encoded.len() / width) as u64;
        if ucchMax < characters {
            fail!(emu, ERROR_INSUFFICIENT_BUFFER, 0);
        }
        api::mem_write(emu, lpTargetPath, &encoded)?;
        Ok(characters)
    }

    #[apihook("QueryPerformanceCounter", argc = 1)]
    fn QueryPerformanceCounter(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        let &[lpPerformanceCount] = argv else { unreachable!() };
        let counter = get_performance_counter(emu)?;
        api::write_qword(emu, lpPerformanceCount, counter)?;
        Ok(true)
    }

    #[apihook("lstrlen", argc = 1)]
    fn lstrlen(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[lpString] = argv else { unreachable!() };
        if lpString == 0 || !emu.is_address_valid(lpString) {
            return Ok(0);
        }
        let s = emu.read_mem_string(lpString, ctx.get_char_width(), 0)?;
        ctx.arg("lpString").set_display(&s);
        Ok(count_chars(&s))
    }

    #[apihook("GetModuleHandleEx", argc = 3)]
    fn GetModuleHandleEx(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[dwFlags, lpModuleName, phModule] = argv else { unreachable!() };
        let hmod = if dwFlags & u64::from(k32defs::GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS) != 0 {
            ctx.arg("lpModuleName").set_display(format!("{lpModuleName:#x}"));
            emu.get_mod_from_addr(lpModuleName).map_or(0, |module| module.borrow().base)
        } else {
            Self::GetModuleHandle(emu, &[lpModuleName], ctx)?
        };
        if phModule != 0 {
            api::write_ptr(emu, phModule, hmod)?;
        }
        Ok(hmod)
    }

    #[apihook("GetModuleHandle", argc = 1)]
    fn GetModuleHandle(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[lpModuleName] = argv else { unreachable!() };
        if lpModuleName == 0 {
            return Ok(current_process(emu)?.borrow().base);
        }
        let lib = emu.read_mem_string(lpModuleName, ctx.get_char_width(), 0)?;
        ctx.arg("lpModuleName").set_display(&lib);
        let find = |is_match: &dyn Fn(&str) -> bool| {
            let mods = emu.get_peb_modules();
            let module = mods.iter().find(|module| is_match(&module.borrow().emu_path));
            module.map_or(0, |module| module.borrow().base)
        };
        if lib.contains(['\\', '/']) {
            let mut path = lib.replace('/', "\\");
            if path.ends_with('.') {
                path.pop();
            } else if winpath::split_extension(&path).1.is_empty() {
                path.push_str(".dll");
            }
            let path = path.to_lowercase();
            return Ok(find(&|emu_path| emu_path.to_lowercase() == path));
        }
        let sname = winemu::normalize_dll_name(winpath::file_stem(&lib)).to_lowercase();
        Ok(find(&|emu_path| winpath::file_stem(emu_path).to_lowercase() == sname))
    }

    #[apihook("GetProcAddress", argc = 2)]
    fn GetProcAddress(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[hModule, lpProcName] = argv else { unreachable!() };
        let mut proc = String::new();
        if lpProcName != 0 && lpProcName < 0x10000 {
            proc = format!("ordinal_{lpProcName}");
        } else if lpProcName != 0
            && let Ok(name) = emu.read_mem_string(lpProcName, 1, 0)
        {
            ctx.arg("lpProcName").set_display(&name);
            proc = name;
        }
        let mut rv = 0;
        if !proc.is_empty() {
            let module = emu.modules.iter().find(|module| module.borrow().base == hModule).cloned();
            if let Some(module) = module {
                rv = emu.resolve_export(&module, &SymbolRef::from(proc.as_str()), false)?;
            }
        }
        if rv == 0 {
            emu.set_last_error(windefs::ERROR_PROC_NOT_FOUND)?;
        }
        Ok(rv)
    }

    #[apihook("ResolveDelayLoadedAPI", argc = 6)]
    fn ResolveDelayLoadedAPI(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[
            ParentModuleBase,
            DelayloadDescriptor,
            _FailureDllHook,
            _FailureSystemHook,
            ThunkAddress,
            _Flags,
        ] = argv
        else {
            unreachable!()
        };
        let ptr_size = emu.get_ptr_size();
        let descriptor: [u8; 20] = emu.mem_read_array(DelayloadDescriptor)?;
        let field = |index: usize| {
            let start = index * 4;
            u64::from(u32::from_le_bytes([
                descriptor[start],
                descriptor[start + 1],
                descriptor[start + 2],
                descriptor[start + 3],
            ]))
        };
        let (attributes, name_rva, hmod_rva, iat_rva, int_rva) =
            (field(0), field(1), field(2), field(3), field(4));
        let base = if attributes & 1 != 0 { ParentModuleBase } else { 0 };
        let dll = emu.read_mem_string(base.wrapping_add(name_rva), 1, 0)?;
        let offset = i128::from(ThunkAddress) - i128::from(base) - i128::from(iat_rva);
        let slot = offset.div_euclid(ptr_size as i128) * ptr_size as i128;
        let thunk = emu.read_ptr((i128::from(base) + i128::from(int_rva) + slot) as u64)?;
        let proc = if thunk >> (ptr_size * 8 - 1) != 0 {
            format!("ordinal_{}", thunk & 0xFFFF)
        } else {
            emu.read_mem_string(base.wrapping_add(thunk).wrapping_add(2), 1, 0)?
        };
        ctx.args.at(1).set_display(format!("{dll}!{proc}"));
        let address = match emu.get_proc(&dll, &SymbolRef::from(proc.as_str())) {
            Err(error) if error.is_windows_error() => 0,
            address => address?,
        };
        if address == 0 {
            fail!(emu, ERROR_PROC_NOT_FOUND, 0);
        }
        api::write_ptr(emu, ThunkAddress, address)?;
        let module = emu
            .get_mod_by_name(winemu::normalize_dll_name(&module_name(&dll)))
            .or_else(|| emu.get_mod_from_addr(address));
        if hmod_rva != 0
            && let Some(module) = module
        {
            let module_base = module.borrow().base;
            api::write_ptr(emu, base.wrapping_add(hmod_rva), module_base)?;
        }
        Ok(address)
    }

    #[apihook("DelayLoadFailureHook", argc = 2)]
    fn DelayLoadFailureHook(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[pszDllName, pszProcName] = argv else { unreachable!() };
        ctx.args.at(0).set_display(emu.read_mem_string(pszDllName, 1, 0)?);
        let name = if pszProcName >> 16 != 0 {
            emu.read_mem_string(pszProcName, 1, 0)?
        } else {
            format!("{pszProcName:#x}")
        };
        ctx.args.at(1).set_display(name);
        fail!(emu, ERROR_PROC_NOT_FOUND, 0)
    }

    #[apihook("ApiSetQueryApiSetPresence", argc = 2)]
    fn ApiSetQueryApiSetPresence(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[Namespace, Present] = argv else { unreachable!() };
        let name = api::read_unicode_string(emu, Namespace)?;
        let host = module_name(&name);
        ctx.arg("Namespace").set_display(name);
        let present = (host.starts_with("api-") || host.starts_with("ext-"))
            && winemu::normalize_dll_name(&host) != host;
        api::mem_write(emu, Present, &[present.into()])?;
        Ok(ddk::STATUS_SUCCESS)
    }

    #[apihook("AllocConsole", argc = 0)]
    fn AllocConsole(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        Ok(true)
    }

    #[apihook("GetConsoleWindow", argc = 0)]
    fn GetConsoleWindow(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let proc = current_process(emu)?;
        let proc = proc.borrow();
        let window = proc.console.as_ref().and_then(|console| console.window.as_ref());
        Ok(window.map_or(0, |window| window.borrow().handle))
    }

    #[apihook("Sleep", argc = 1)]
    fn Sleep(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        let &[dwMilliseconds] = argv else { unreachable!() };
        if dwMilliseconds != 0xFFFFFFFF { advance_clock(emu, dwMilliseconds) } else { Ok(()) }
    }

    #[apihook("SwitchToThread", argc = 0)]
    fn SwitchToThread(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        Ok(false)
    }

    #[apihook("SleepEx", argc = 2)]
    fn SleepEx(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        let &[dwMilliseconds, _bAlertable] = argv else { unreachable!() };
        if dwMilliseconds != 0xFFFFFFFF { advance_clock(emu, dwMilliseconds) } else { Ok(()) }
    }

    #[apihook("GlobalAlloc", argc = 2)]
    fn GlobalAlloc(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[_uFlags, dwBytes] = argv else { unreachable!() };
        emu.heap_alloc(dwBytes, "GlobalAlloc")
    }

    #[apihook("GlobalSize", argc = 1)]
    fn GlobalSize(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[hMem] = argv else { unreachable!() };
        let Some(size) = api::heap_size(emu, hMem) else { fail!(emu, ERROR_INVALID_PARAMETER, 0) };
        emu.set_last_error(windefs::ERROR_SUCCESS)?;
        Ok(size)
    }

    #[apihook("GlobalFlags", argc = 1)]
    fn GlobalFlags(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        const GMEM_INVALID_HANDLE: u32 = 0x8000;
        let &[hMem] = argv else { unreachable!() };
        let map = emu.get_mem_maps().iter().rfind(|map| map.borrow().base == hMem);
        let flags = map.map_or(0, |map| map.borrow().flags);
        if flags == 0 {
            fail!(emu, ERROR_INVALID_PARAMETER, GMEM_INVALID_HANDLE);
        }
        emu.set_last_error(windefs::ERROR_SUCCESS)?;
        Ok(flags)
    }

    #[apihook("LocalAlloc", argc = 2)]
    fn LocalAlloc(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[_uFlags, uBytes] = argv else { unreachable!() };
        emu.heap_alloc(uBytes, "LocalAlloc")
    }

    #[apihook("HeapAlloc", argc = 3)]
    fn HeapAlloc(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[_hHeap, _dwFlags, dwBytes] = argv else { unreachable!() };
        let chunk = emu.heap_alloc(dwBytes, "HeapAlloc")?;
        if chunk != 0 {
            emu.set_last_error(windefs::ERROR_SUCCESS)?;
        }
        Ok(chunk)
    }

    #[apihook("HeapSize", argc = 3)]
    fn HeapSize(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[_hHeap, _dwFlags, lpMem] = argv else { unreachable!() };
        Ok(api::heap_size(emu, lpMem).unwrap_or_else(|| get_max_int(emu)))
    }

    #[apihook("GetTickCount", argc = 0)]
    fn GetTickCount(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<i64> {
        advance_tick_count(emu, 20)?;
        Ok(state(emu).tick_counter)
    }

    #[apihook("GetTickCount64", argc = 0)]
    fn GetTickCount64(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<i64> {
        advance_tick_count(emu, 20)?;
        let tick_counter = state(emu).tick_counter;
        if !emu.is_x64() {
            emu.reg_write(e_arch::X86_REG_EDX, (tick_counter >> 32) as u64);
            return Ok(tick_counter & 0xFFFFFFFF);
        }
        Ok(tick_counter)
    }

    #[apihook("lstrcat", argc = 2)]
    fn lstrcat(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[lpString1, lpString2] = argv else { unreachable!() };
        if lpString1 == 0 || lpString2 == 0 {
            return Ok(0);
        }
        let cw = ctx.get_char_width();
        let s1 = emu.read_mem_string(lpString1, cw, 0)?;
        let s2 = emu.read_mem_string(lpString2, cw, 0)?;
        ctx.arg("lpString1").set_display(&s1);
        ctx.arg("lpString2").set_display(&s2);
        api::mem_write(emu, lpString1, &encode_terminated(&(s1 + &s2), cw)?)?;
        Ok(lpString1)
    }

    #[apihook("lstrcpyn", argc = 3)]
    fn lstrcpyn(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[lpString1, lpString2, iMaxLength] = argv else { unreachable!() };
        if lpString1 == 0 || lpString2 == 0 {
            return Ok(0);
        }
        let cw = ctx.get_char_width();
        let s = emu.read_mem_string(lpString2, cw, 0)?;
        ctx.arg("lpString2").set_display(&s);
        // A length of 0 drops the last character.
        let length = iMaxLength.checked_sub(1).unwrap_or(count_chars(&s).saturating_sub(1));
        emu.write_mem_string(&(take_chars(&s, length as usize) + "\0"), lpString1, cw)?;
        Ok(lpString1)
    }

    #[apihook("lstrcpy", argc = 2)]
    fn lstrcpy(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[lpString1, lpString2] = argv else { unreachable!() };
        if lpString1 == 0 || lpString2 == 0 {
            return Ok(0);
        }
        let cw = ctx.get_char_width();
        let s = emu.read_mem_string(lpString2, cw, 0)?;
        ctx.arg("lpString2").set_display(&s);
        emu.write_mem_string(&(s + "\0"), lpString1, cw)?;
        Ok(lpString1)
    }

    #[apihook("IsBadReadPtr", argc = 2)]
    fn IsBadReadPtr(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        let &[lp, ucb] = argv else { unreachable!() };
        Ok(!is_range_valid(emu, lp, ucb))
    }

    #[apihook("HeapReAlloc", argc = 4)]
    fn HeapReAlloc(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[hHeap, _dwFlags, lpMem, dwBytes] = argv else { unreachable!() };
        if hHeap == 0 || lpMem == 0 || dwBytes == 0 {
            return Ok(0);
        }
        reallocate(emu, lpMem, dwBytes, "HeapReAlloc")
    }

    #[apihook("LocalReAlloc", argc = 3)]
    fn LocalReAlloc(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[hMem, uBytes, _uFlags] = argv else { unreachable!() };
        if hMem == 0 || uBytes == 0 {
            return Ok(0);
        }
        reallocate(emu, hMem, uBytes, "LocalReAlloc")
    }

    #[apihook("HeapCreate", argc = 3)]
    fn HeapCreate(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        create_heap(emu)
    }

    #[apihook("GetCurrentThread", argc = 0)]
    fn GetCurrentThread(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Ok(get_max_int(emu) - 1)
    }

    /// Each process has its own indexes in sequence from 0. The handler does not reuse an index after TlsFree, and it
    /// does not return TLS_OUT_OF_INDEXES.
    #[apihook("TlsAlloc", argc = 0)]
    fn TlsAlloc(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let proc = current_process(emu)?;
        let mut proc = proc.borrow_mut();
        proc.next_tls_index += 1;
        Ok(proc.next_tls_index - 1)
    }

    /// The thread object, and not TEB.TlsExpansionSlots, has the values of the expansion slots, indexes 64 to 1087.
    #[apihook("TlsSetValue", argc = 2)]
    fn TlsSetValue(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        let &[dwTlsIndex, lpTlsValue] = argv else { unreachable!() };
        let index = dwTlsIndex as u32 as usize;
        let thread = current_thread(emu)?;
        if index < TLS_MINIMUM_AVAILABLE {
            let mut thread = thread.borrow_mut();
            let teb = thread.get_teb(emu)?;
            teb.object.TlsSlots[index] = lpTlsValue;
            teb.write_back(emu)?;
        } else if index < TLS_MINIMUM_AVAILABLE + TLS_EXPANSION_SLOTS {
            thread.borrow_mut().tls_expansion_slots.insert(index as u64, lpTlsValue);
        } else {
            fail!(emu, ERROR_INVALID_PARAMETER, false);
        }
        emu.set_last_error(windefs::ERROR_SUCCESS)?;
        Ok(true)
    }

    /// The thread object, and not TEB.TlsExpansionSlots, has the values of the expansion slots, indexes 64 to 1087.
    #[apihook("TlsGetValue", argc = 1)]
    fn TlsGetValue(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[dwTlsIndex] = argv else { unreachable!() };
        let index = dwTlsIndex as u32 as usize;
        let thread = current_thread(emu)?;
        let rv = if index < TLS_MINIMUM_AVAILABLE {
            thread.borrow_mut().get_teb(emu)?.object.TlsSlots[index]
        } else if index < TLS_MINIMUM_AVAILABLE + TLS_EXPANSION_SLOTS {
            thread.borrow().tls_expansion_slots.get(&(index as u64)).copied().unwrap_or(0)
        } else {
            fail!(emu, ERROR_INVALID_PARAMETER, 0);
        };
        emu.set_last_error(windefs::ERROR_SUCCESS)?;
        Ok(rv)
    }

    /// Each process has its own indexes in sequence from 0. The handler does not reuse an index after FlsFree, and it
    /// does not return FLS_OUT_OF_INDEXES. It does not call lpCallback.
    #[apihook("FlsAlloc", argc = 1)]
    fn FlsAlloc(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let proc = current_process(emu)?;
        let mut proc = proc.borrow_mut();
        proc.next_fls_index += 1;
        Ok(proc.next_fls_index - 1)
    }

    #[apihook("FlsSetValue", argc = 2)]
    fn FlsSetValue(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        let &[dwFlsIndex, lpFlsData] = argv else { unreachable!() };
        let thread = current_thread(emu)?;
        if dwFlsIndex >= u64::from(current_process(emu)?.borrow().next_fls_index.max(1)) {
            fail!(emu, ERROR_INVALID_PARAMETER, false);
        }
        {
            let fls = &mut thread.borrow_mut().fls;
            let index = dwFlsIndex as usize;
            if fls.len() <= index {
                fls.resize(index + 1, 0);
            }
            fls[index] = lpFlsData;
        }
        emu.set_last_error(windefs::ERROR_SUCCESS)?;
        Ok(true)
    }

    #[apihook("FlsGetValue", argc = 1)]
    fn FlsGetValue(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[dwFlsIndex] = argv else { unreachable!() };
        let thread = current_thread(emu)?;
        if dwFlsIndex >= u64::from(current_process(emu)?.borrow().next_fls_index.max(1)) {
            fail!(emu, ERROR_INVALID_PARAMETER, 0);
        }
        let rv = thread.borrow().fls.get(dwFlsIndex as usize).copied().unwrap_or(0);
        emu.set_last_error(windefs::ERROR_SUCCESS)?;
        Ok(rv)
    }

    /// The encoded pointer is the pointer plus 1.
    #[apihook("EncodePointer", argc = 1)]
    fn EncodePointer(_emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[Ptr] = argv else { unreachable!() };
        Ok(Ptr.wrapping_add(1))
    }

    #[apihook("DecodePointer", argc = 1)]
    fn DecodePointer(_emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[Ptr] = argv else { unreachable!() };
        Ok(Ptr.wrapping_sub(1))
    }

    #[apihook("InitializeCriticalSectionAndSpinCount", argc = 2)]
    fn InitializeCriticalSectionAndSpinCount(
        _emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<bool> {
        Ok(true)
    }

    #[apihook("EnterCriticalSection", argc = 1)]
    fn EnterCriticalSection(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    #[apihook("LeaveCriticalSection", argc = 1)]
    fn LeaveCriticalSection(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    #[apihook("InterlockedIncrement", argc = 1)]
    fn InterlockedIncrement(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[Addend] = argv else { unreachable!() };
        let value = read_dword(emu, Addend)?.wrapping_add(1);
        api::write_dword(emu, Addend, value)?;
        Ok(value)
    }

    #[apihook("InterlockedDecrement", argc = 1)]
    fn InterlockedDecrement(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[Addend] = argv else { unreachable!() };
        let value = read_dword(emu, Addend)?.wrapping_sub(1);
        api::write_dword(emu, Addend, value)?;
        Ok(value)
    }

    #[apihook("InterlockedExchangeAdd", argc = 2)]
    fn InterlockedExchangeAdd(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[Addend, Value] = argv else { unreachable!() };
        let old = read_dword(emu, Addend)?;
        api::write_dword(emu, Addend, old.wrapping_add(Value as u32))?;
        Ok(old)
    }

    /// Each process has its own buffer, and each call returns the same buffer, as on Windows.
    #[apihook("GetCommandLine", argc = 0)]
    fn GetCommandLine(emu: &mut WindowsEmulator, _argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let cw = ctx.get_char_width();
        let proc = current_process(emu)?;
        if let Some(cmd_ptr) = proc.borrow().command_line_buffers.get(&cw) {
            return Ok(*cmd_ptr);
        }
        let data = encode_terminated(&proc.borrow().cmdline, cw)?;
        let cmd_ptr = emu.mem_alloc(data.len() as u64, &format!("api.command_line.{}", ctx.func_name))?;
        api::mem_write(emu, cmd_ptr, &data)?;
        proc.borrow_mut().command_line_buffers.insert(cw, cmd_ptr);
        Ok(cmd_ptr)
    }

    #[apihook("ExpandEnvironmentStrings", argc = 3)]
    fn ExpandEnvironmentStrings(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[lpSrc, lpDst, nSize] = argv else { unreachable!() };
        let cw = ctx.get_char_width();
        if lpSrc == 0 {
            return Ok(0);
        }
        let src = emu.read_mem_string(lpSrc, cw, 0)?;
        ctx.arg("lpSrc").set_display(&src);
        let dst = expand_environment(emu, &src);
        let rv = count_chars(&dst) + 1;
        if lpDst != 0 && nSize >= rv {
            emu.write_mem_string(&dst, lpDst, cw)?;
            ctx.arg("lpDst").set_display(dst);
        }
        Ok(rv)
    }

    #[apihook("GetEnvironmentStrings", argc = 0)]
    fn GetEnvironmentStrings(emu: &mut WindowsEmulator, _argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let cw = ctx.get_char_width();
        let mut out: String = emu.get_env().iter().map(|(name, value)| format!("{name}={value}\0")).collect();
        out.push('\0');
        let tag = format!("api.environment.{}", ctx.func_name);
        let env_ptr = emu.mem_alloc(count_chars(&out) * cw as u64, &tag)?;
        api::mem_write(emu, env_ptr, &api::encode_string(&out, cw)?)?;
        Ok(env_ptr)
    }

    #[apihook("FreeEnvironmentStrings", argc = 1)]
    fn FreeEnvironmentStrings(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        let &[penv] = argv else { unreachable!() };
        let is_environment = emu.get_address_map(penv).is_some_and(|map| {
            let map = map.borrow();
            map.base == penv && map.get_tag().starts_with("api.environment.")
        });
        if is_environment {
            emu.mem_free(penv)?;
        }
        Ok(true)
    }

    #[apihook("GetFullPathName", argc = 4)]
    fn GetFullPathName(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[lpFileName, nBufferLength, lpBuffer, lpFilePart] = argv else { unreachable!() };
        let cw = ctx.get_char_width();
        if lpFileName == 0 {
            return Ok(0);
        }
        let name = emu.read_mem_string(lpFileName, cw, 0)?;
        let base_name = winpath::basename(&name);
        let length = count_chars(&name);
        if lpBuffer == 0 || nBufferLength < length + 1 {
            return Ok(length + 1);
        }
        emu.write_mem_string(&name, lpBuffer, cw)?;
        if lpFilePart != 0 {
            let offset = (length - count_chars(base_name)) * cw as u64;
            let ptr = if base_name.is_empty() { 0 } else { lpBuffer.wrapping_add(offset) };
            api::write_ptr(emu, lpFilePart, ptr)?;
        }
        Ok(length)
    }

    #[apihook("GetFinalPathNameByHandle", argc = 4)]
    fn GetFinalPathNameByHandle(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[hFile, lpszFilePath, cchFilePath, dwFlags] = argv else { unreachable!() };
        let (cchFilePath, dwFlags) = (cchFilePath & 0xFFFFFFFF, dwFlags & 0xFFFFFFFF);
        let cw = ctx.get_char_width();
        let is_volume_name = matches!(
            dwFlags & VOLUME_NAME_MASK,
            VOLUME_NAME_DOS | VOLUME_NAME_GUID | VOLUME_NAME_NT | VOLUME_NAME_NONE
        );
        if dwFlags & !(VOLUME_NAME_MASK | FILE_NAME_OPENED) != 0 || !is_volume_name {
            fail!(emu, ERROR_INVALID_PARAMETER, 0);
        }
        let Some(file) = api::get_file(emu, hFile) else { fail!(emu, ERROR_INVALID_HANDLE, 0) };
        let Some(path) = get_final_path(emu, &file.borrow().path, dwFlags) else {
            fail!(emu, ERROR_PATH_NOT_FOUND, 0);
        };
        let length = count_chars(&path);
        if lpszFilePath == 0 || cchFilePath <= length {
            return Ok(length + 1);
        }
        emu.write_mem_string(&path, lpszFilePath, cw)?;
        Ok(length)
    }

    #[apihook("GetStartupInfo", argc = 1)]
    fn GetStartupInfo(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<()> {
        let &[lpStartupInfo] = argv else { unreachable!() };
        let cw = ctx.get_char_width();
        let mut si = k32defs::STARTUPINFO::new(emu.get_ptr_size());

        // The desktop and title strings are written once per process and width
        let proc = current_process(emu)?;
        let key = (proc.clone(), cw);
        let ptrs = match state(emu).startup_info.get(&key) {
            Some(ptrs) => *ptrs,
            None => {
                let sn = if cw == 2 { "W" } else { "A" };
                let desktop = proc.borrow().get_desktop_name(emu);
                let title = {
                    let proc = proc.borrow();
                    if proc.title.is_empty() { proc.path.clone() } else { proc.title.clone() }
                };
                let mut ptrs = [0; 2];
                for (ptr, (field, text)) in ptrs.iter_mut().zip([("lpDesktop", desktop), ("lpTitle", title)])
                {
                    let size = api::encode_string(&text, cw)?.len() + cw;
                    *ptr = emu.mem_alloc(size as u64, &format!("api.struct.STARTUPINFO{sn}.{field}"))?;
                    emu.write_mem_string(&text, *ptr, cw)?;
                }
                state(emu).startup_info.insert(key, ptrs);
                ptrs
            }
        };
        [si.lpDesktop, si.lpTitle] = ptrs;
        si.cb = si.sizeof() as u32;
        si.hStdInput = 0;
        si.hStdOutput = 1;
        si.hStdError = 2;
        api::mem_write(emu, lpStartupInfo, &si.get_bytes())
    }

    #[apihook("GetStdHandle", argc = 1)]
    fn GetStdHandle(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[nStdHandle] = argv else { unreachable!() };
        Ok(current_process(emu)?.borrow().get_std_handle(nStdHandle))
    }

    #[apihook("SetStdHandle", argc = 2)]
    fn SetStdHandle(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        let &[nStdHandle, hHandle] = argv else { unreachable!() };
        if !current_process(emu)?.borrow_mut().set_std_handle(nStdHandle, hHandle) {
            fail!(emu, ERROR_INVALID_HANDLE, false);
        }
        Ok(true)
    }

    #[apihook("GetFileType", argc = 1)]
    fn GetFileType(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        const FILE_TYPE_UNKNOWN: u32 = 0;
        const FILE_TYPE_DISK: u32 = 1;
        const FILE_TYPE_CHAR: u32 = 2;
        const FILE_TYPE_PIPE: u32 = 3;

        let &[hFile] = argv else { unreachable!() };
        if is_std_handle(emu, hFile) {
            return Ok(FILE_TYPE_CHAR);
        }
        let Some(file) = emu.get_handle_object::<Shared<File>>(hFile) else {
            fail!(emu, ERROR_INVALID_HANDLE, FILE_TYPE_UNKNOWN);
        };
        Ok(match file.borrow().kind {
            FileKind::NullDevice => FILE_TYPE_CHAR,
            FileKind::Pipe(_) => FILE_TYPE_PIPE,
            FileKind::File => FILE_TYPE_DISK,
        })
    }

    #[apihook("SetHandleCount", argc = 1)]
    fn SetHandleCount(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[uNumber] = argv else { unreachable!() };
        fail!(emu, ERROR_INVALID_HANDLE, uNumber)
    }

    #[apihook("GetACP", argc = 0)]
    fn GetACP(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(codepage::ANSI_CODE_PAGE)
    }

    /// CP_ACP, CP_OEMCP and CP_THREAD_ACP are not valid here: Windows wants a real code page number.
    #[apihook("IsValidCodePage", argc = 1)]
    fn IsValidCodePage(_emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        let &[CodePage] = argv else { unreachable!() };
        Ok([codepage::ANSI_CODE_PAGE, codepage::OEM_CODE_PAGE, codepage::CP_UTF8]
            .iter()
            .any(|code_page| u64::from(*code_page) == CodePage))
    }

    #[apihook("GetCPInfo", argc = 2)]
    fn GetCPInfo(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        let &[CodePage, lpCPInfo] = argv else { unreachable!() };
        if codepage::get_codec(CodePage).is_err() {
            fail!(emu, ERROR_INVALID_PARAMETER, false);
        }
        // CPINFO: MaxCharSize, DefaultChar and LeadByte
        let mut info = [0; 18];
        info[0] = if CodePage == u64::from(codepage::CP_UTF8) { 4 } else { 1 };
        info[4] = b'?';
        api::mem_write(emu, lpCPInfo, &info)?;
        Ok(true)
    }

    #[apihook("WideCharToMultiByte", argc = 8)]
    fn WideCharToMultiByte(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[
            CodePage,
            _dwFlags,
            lpWideCharStr,
            cchWideChar,
            lpMultiByteStr,
            cbMultiByte,
            lpDefaultChar,
            lpUsedDefaultChar,
        ] = argv
        else {
            unreachable!()
        };
        let cchWideChar = cchWideChar as u32;
        let cbMultiByte = cbMultiByte as u32 as usize;
        if lpWideCharStr == 0 || cchWideChar == 0 {
            fail!(emu, ERROR_INVALID_PARAMETER, 0);
        }
        // Windows takes no default character for UTF-8
        if CodePage == u64::from(codepage::CP_UTF8) && (lpDefaultChar != 0 || lpUsedDefaultChar != 0) {
            fail!(emu, ERROR_INVALID_PARAMETER, 0);
        }
        let wcs = if cchWideChar == u32::MAX {
            let mut wcs = Vec::new();
            let mut address = lpWideCharStr;
            while address.checked_add(2).is_some_and(|next| emu.is_address_valid(next)) {
                let unit: [u8; 2] = emu.mem_read_array(address)?;
                wcs.extend(unit);
                if unit == [0, 0] {
                    break;
                }
                address += 2;
            }
            wcs
        } else {
            emu.mem_read(lpWideCharStr, cchWideChar as usize * 2)?
        };
        let units: Vec<u16> =
            wcs.chunks_exact(2).map(|unit| u16::from_le_bytes([unit[0], unit[1]])).collect();
        let text = String::from_utf16_lossy(&units);
        let Ok(cs) = codepage::encode_code_page(&text, CodePage) else {
            fail!(emu, ERROR_INVALID_PARAMETER, 0);
        };
        emu.set_last_error(windefs::ERROR_SUCCESS)?;
        if lpMultiByteStr != 0 && cbMultiByte != 0 && cs.len() > cbMultiByte {
            api::mem_write(emu, lpMultiByteStr, &cs[..cbMultiByte])?;
            fail!(emu, ERROR_INSUFFICIENT_BUFFER, 0);
        }
        if lpUsedDefaultChar != 0 {
            // The encoder puts the default character in place of each character that the code page does not have
            let used_default = codepage::decode_code_page(&cs, CodePage)? != text;
            api::write_dword(emu, lpUsedDefaultChar, used_default.into())?;
        }
        if lpMultiByteStr != 0 && cbMultiByte != 0 {
            api::mem_write(emu, lpMultiByteStr, &cs)?;
        }
        Ok(cs.len() as u64)
    }

    #[apihook("MultiByteToWideChar", argc = 6)]
    fn MultiByteToWideChar(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[CodePage, _dwFlags, lpMultiByteStr, cbMultiByte, lpWideCharStr, cchWideChar] = argv else {
            unreachable!()
        };
        let cchWideChar = cchWideChar as u32 as usize;
        let mut cbMultiByte = cbMultiByte as u32 as usize;
        if lpMultiByteStr == 0 || cbMultiByte == 0 || (cchWideChar != 0 && lpWideCharStr == 0) {
            fail!(emu, ERROR_INVALID_PARAMETER, 0);
        }
        if cbMultiByte == u32::MAX as usize {
            cbMultiByte = emu.mem_string_len(lpMultiByteStr, 1)? + 1;
        }
        let data = emu.mem_read(lpMultiByteStr, cbMultiByte)?;
        let Ok(mbs) = codepage::decode_code_page(&data, CodePage) else {
            fail!(emu, ERROR_INVALID_PARAMETER, 0);
        };
        ctx.arg("lpMultiByteStr").set_display(mbs.trim_end_matches('\0'));
        let ws = codepage::encode_utf16(&mbs);
        let length = ws.len() / 2;
        emu.set_last_error(windefs::ERROR_SUCCESS)?;
        if cchWideChar == 0 {
            return Ok(length as u64);
        }
        if length > cchWideChar {
            api::mem_write(emu, lpWideCharStr, &ws[..cchWideChar * 2])?;
            fail!(emu, ERROR_INSUFFICIENT_BUFFER, 0);
        }
        api::mem_write(emu, lpWideCharStr, &ws)?;
        Ok(length as u64)
    }

    #[apihook("GetStringTypeA", argc = 5)]
    fn GetStringTypeA(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        Self::GetStringTypeW(emu, &argv[1..], ctx)
    }

    #[apihook("GetStringTypeW", argc = 4)]
    fn GetStringTypeW(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        const CT_CTYPE1: u64 = 1;
        let &[dwInfoType, lpSrcStr, cchSrc, lpCharType] = argv else { unreachable!() };
        let cw = ctx.get_char_width();
        let mut cchSrc = cchSrc;
        if cchSrc as u32 == u32::MAX {
            cchSrc = emu.mem_string_len(lpSrcStr, cw)? as u64 + 1;
        }
        if dwInfoType != CT_CTYPE1 {
            return Ok(0);
        }
        let wcs = emu.mem_read(lpSrcStr, cchSrc.saturating_mul(cw as u64) as usize)?;
        let output: Vec<u8> = wcs.chunks(cw).flat_map(|unit| get_ctype1(unit).to_le_bytes()).collect();
        api::mem_write(emu, lpCharType, &output)?;
        Ok(u32::from(!output.is_empty()))
    }

    #[apihook("LCMapString", argc = 6)]
    fn LCMapString(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[_Locale, _dwMapFlags, lpSrcStr, cchSrc, lpDestStr, cchDest] = argv else { unreachable!() };
        map_locale_string(emu, lpSrcStr, cchSrc, lpDestStr, cchDest, ctx.get_char_width())
    }

    #[apihook("LCMapStringEx", argc = 9)]
    fn LCMapStringEx(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[
            _lpLocaleName,
            _dwMapFlags,
            lpSrcStr,
            cchSrc,
            lpDestStr,
            cchDest,
            _lpVersionInformation,
            _lpReserved,
            _sortHandle,
        ] = argv
        else {
            unreachable!()
        };
        map_locale_string(emu, lpSrcStr, cchSrc, lpDestStr, cchDest, 2)
    }

    #[apihook("GetModuleFileName", argc = 3)]
    fn GetModuleFileName(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[hModule, lpFilename, nSize] = argv else { unreachable!() };
        let cw = ctx.get_char_width();
        let current = emu.get_current_module();
        let filename = if hModule == 0 {
            current_process(emu)?.borrow().path.clone()
        } else if let Some(module) = current.filter(|module| module.borrow().base == hModule) {
            module.borrow().emu_path.clone()
        } else {
            let modules = emu.get_peb_modules();
            let module = modules.iter().rfind(|module| module.borrow().base == hModule);
            module.map(|module| module.borrow().emu_path.clone()).unwrap_or_default()
        };
        if filename.is_empty() {
            return Ok(0);
        }
        ctx.arg("lpFilename").set_display(&filename);
        let mut out = api::encode_string(&filename, cw)?;
        let mut size = (out.len() / cw) as u64;
        if nSize < size + 1 {
            emu.set_last_error(windefs::ERROR_INSUFFICIENT_BUFFER)?;
            out.truncate(nSize.saturating_sub(1) as usize * cw);
            size = nSize;
        }
        if nSize != 0 {
            out.extend(std::iter::repeat_n(0, cw));
            api::mem_write(emu, lpFilename, &out)?;
        }
        Ok(size)
    }

    #[apihook("HeapFree", argc = 3)]
    fn HeapFree(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[_hHeap, _dwFlags, lpMem] = argv else { unreachable!() };
        if lpMem != 0 && !api::heap_free(emu, lpMem)? {
            fail!(emu, ERROR_INVALID_PARAMETER, 0);
        }
        fail!(emu, ERROR_SUCCESS, 1)
    }

    #[apihook("LocalFree", argc = 1)]
    fn LocalFree(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[hMem] = argv else { unreachable!() };
        if hMem == 0 {
            return Ok(0);
        }
        if !api::heap_free(emu, hMem)? {
            fail!(emu, ERROR_INVALID_HANDLE, hMem);
        }
        fail!(emu, ERROR_SUCCESS, 0)
    }

    #[apihook("GlobalHandle", argc = 1)]
    fn GlobalHandle(_emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[pMem] = argv else { unreachable!() };
        Ok(pMem)
    }

    #[apihook("GlobalUnlock", argc = 1)]
    fn GlobalUnlock(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(0)
    }

    #[apihook("GlobalFree", argc = 1)]
    fn GlobalFree(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[hMem] = argv else { unreachable!() };
        if hMem != 0 && !api::heap_free(emu, hMem)? {
            fail!(emu, ERROR_INVALID_HANDLE, hMem);
        }
        Ok(0)
    }

    #[apihook("GetSystemDirectory", argc = 2)]
    fn GetSystemDirectory(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[lpBuffer, uSize] = argv else { unreachable!() };
        let is_windows = ctx.func_name.contains("WindowsDirectory");
        let sysroot = if is_windows { "C:\\Windows" } else { "C:\\Windows\\system32" };
        ctx.arg("lpBuffer").set_display(sysroot);
        let size = sysroot.len() as u64 + 1;
        if size > uSize {
            fail!(emu, ERROR_INSUFFICIENT_BUFFER, size);
        }
        let out = encode_terminated(sysroot, ctx.get_char_width())?;
        api::mem_write(emu, lpBuffer, &out)?;
        fail!(emu, ERROR_SUCCESS, size - 1)
    }

    #[apihook("IsDBCSLeadByte", argc = 1)]
    fn IsDBCSLeadByte(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        Ok(false)
    }

    #[apihook("IsDBCSLeadByteEx", argc = 2)]
    fn IsDBCSLeadByteEx(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        Ok(false)
    }

    #[apihook("SetEnvironmentVariable", argc = 2)]
    fn SetEnvironmentVariable(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<bool> {
        let &[lpName, lpValue] = argv else { unreachable!() };
        let cw = ctx.get_char_width();
        if lpName != 0 && lpValue != 0 {
            let name = emu.read_mem_string(lpName, cw, 0)?;
            let val = emu.read_mem_string(lpValue, cw, 0)?;
            ctx.arg("lpName").set_display(&name);
            ctx.arg("lpValue").set_display(&val);
            emu.set_env(&name, &val);
        }
        Ok(true)
    }

    #[apihook("SetDllDirectory", argc = 1)]
    fn SetDllDirectory(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<bool> {
        let &[lpPathName] = argv else { unreachable!() };
        if lpPathName != 0 {
            let path = emu.read_mem_string(lpPathName, ctx.get_char_width(), 0)?;
            ctx.arg("lpPathName").set_display(path);
        }
        Ok(true)
    }

    #[apihook("GetWindowsDirectory", argc = 2)]
    fn GetWindowsDirectory(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        Self::GetSystemDirectory(emu, argv, ctx)
    }

    #[apihook("GetSystemWindowsDirectory", argc = 2)]
    fn GetSystemWindowsDirectory(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        Self::GetSystemDirectory(emu, argv, ctx)
    }

    /// Speakeasy does not look up a named mapping that exists. Each call makes a new mapping and sets the last error to
    /// ERROR_SUCCESS, never to ERROR_ALREADY_EXISTS.
    #[apihook("CreateFileMapping", argc = 6)]
    fn CreateFileMapping(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<Option<u64>> {
        let &[hFile, _lpFileMappingAttributes, flProtect, dwMaximumSizeHigh, dwMaximumSizeLow, lpName] = argv
        else {
            unreachable!()
        };
        let size = combine_offset(dwMaximumSizeHigh, dwMaximumSizeLow);
        let mut name = String::new();
        if lpName != 0 {
            name = emu.read_mem_string(lpName, ctx.get_char_width(), 0)?;
            ctx.arg("lpName").set_display(&name);
        }
        let mut file = None;
        if hFile != 0 && hFile as i32 != -1 {
            file = api::get_file(emu, hFile);
            if file.is_none() {
                fail!(emu, ERROR_INVALID_HANDLE, Some(0));
            }
        }
        if let Some(file) = file.filter(|_| flProtect & u64::from(PAGE_PROTECTION_FLAGS::SEC_IMAGE) != 0) {
            let data = file.borrow_mut().get_contents()?;
            if Pe::parse(&data).is_err() {
                fail!(emu, ERROR_BAD_EXE_FORMAT, Some(0));
            }
        }
        emu.set_last_error(windefs::ERROR_SUCCESS)?;
        Ok(FileManager::file_create_mapping(emu, hFile, Some(name), size, flProtect as u32))
    }

    #[apihook("MapViewOfFile", argc = 5)]
    fn MapViewOfFile(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        map_view(emu, argv, 0)
    }

    #[apihook("MapViewOfFileEx", argc = 6)]
    fn MapViewOfFileEx(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        map_view(emu, &argv[..5], argv[5])
    }

    #[apihook("UnmapViewOfFile", argc = 1)]
    fn UnmapViewOfFile(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        let &[lpBaseAddress] = argv else { unreachable!() };
        if emu.get_address_map(lpBaseAddress).is_none() {
            fail!(emu, ERROR_INVALID_PARAMETER, false);
        }
        emu.mem_free(lpBaseAddress)?;
        fail!(emu, ERROR_SUCCESS, true)
    }

    #[apihook("GetSystemInfo", argc = 1)]
    fn GetSystemInfo(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        let &[lpSystemInfo] = argv else { unreachable!() };
        let mut si = k32defs::SYSTEM_INFO::new(emu.get_ptr_size());
        si.dwPageSize = 0x1000;
        si.lpMinimumApplicationAddress = 0x10000;
        si.lpMaximumApplicationAddress = get_max_application_address(emu);
        si.dwActiveProcessorMask = (1 << PROCESSOR_COUNT) - 1;
        si.dwNumberOfProcessors = PROCESSOR_COUNT;
        si.dwAllocationGranularity = 0x10000;
        si.wProcessorLevel = 6;
        (si.wProcessorArchitecture, si.dwProcessorType) = if emu.get_ptr_size() == 4 {
            (k32defs::PROCESSOR_ARCHITECTURE_INTEL as u16, k32defs::PROCESSOR_INTEL_PENTIUM)
        } else {
            (k32defs::PROCESSOR_ARCHITECTURE_AMD64 as u16, k32defs::PROCESSOR_AMD_X8664)
        };
        api::mem_write(emu, lpSystemInfo, &si.get_bytes())
    }

    #[apihook("GetFileAttributes", argc = 1)]
    fn GetFileAttributes(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[lpFileName] = argv else { unreachable!() };
        if lpFileName == 0 {
            fail!(emu, ERROR_PATH_NOT_FOUND, windefs::INVALID_FILE_ATTRIBUTES);
        }
        let target = emu.read_mem_string(lpFileName, ctx.get_char_width(), 0)?;
        ctx.arg("lpFileName").set_display(&target);
        if target.is_empty() {
            fail!(emu, ERROR_PATH_NOT_FOUND, windefs::INVALID_FILE_ATTRIBUTES);
        }
        if emu.fileman.is_directory(&target) {
            return Ok(windefs::FILE_ATTRIBUTE_DIRECTORY);
        }
        if emu.does_file_exist(&target) {
            return Ok(windefs::FILE_ATTRIBUTE_NORMAL);
        }
        fail!(emu, ERROR_FILE_NOT_FOUND, windefs::INVALID_FILE_ATTRIBUTES)
    }

    #[apihook("GetFileAttributesEx", argc = 3)]
    fn GetFileAttributesEx(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<bool> {
        let &[lpFileName, fInfoLevelId, lpFileInformation] = argv else { unreachable!() };
        if lpFileName == 0 {
            fail!(emu, ERROR_PATH_NOT_FOUND, false);
        }
        let filename = emu.read_mem_string(lpFileName, ctx.get_char_width(), 0)?;
        ctx.arg("lpFileName").set_display(&filename);
        if filename.is_empty() {
            fail!(emu, ERROR_PATH_NOT_FOUND, false);
        }
        if fInfoLevelId != u64::from(GET_FILEEX_INFO_LEVELS::GetFileExInfoStandard) {
            return Ok(false);
        }
        ctx.arg("fInfoLevelId").set_display(decode(&GET_FILEEX_INFO_LEVELS::TABLE, fInfoLevelId));
        let mut file_data = k32defs::WIN32_FILE_ATTRIBUTE_DATA::new(emu.get_ptr_size());
        let timestamp = get_system_time(emu)?;
        let ft = get_filetime_struct(emu, timestamp);
        file_data.ftCreationTime = ft.clone();
        file_data.ftLastAccessTime = ft.clone();
        file_data.ftLastWriteTime = ft;
        if emu.fileman.is_directory(&filename) {
            file_data.dwFileAttributes = windefs::FILE_ATTRIBUTE_DIRECTORY;
        } else {
            let Some(full_size) = FileManager::get_file_size(emu, &filename)? else {
                fail!(emu, ERROR_FILE_NOT_FOUND, false);
            };
            file_data.dwFileAttributes = windefs::FILE_ATTRIBUTE_NORMAL;
            file_data.nFileSizeHigh = (full_size >> 32) as u32;
            file_data.nFileSizeLow = full_size as u32;
        }
        emu.set_last_error(windefs::ERROR_SUCCESS)?;
        api::mem_write(emu, lpFileInformation, &file_data.get_bytes())?;
        Ok(true)
    }

    #[apihook("GetFileTime", argc = 4)]
    fn GetFileTime(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        let &[_hFile, lpCreationTime, lpLastAccessTime, lpLastWriteTime] = argv else { unreachable!() };
        let timestamp = get_system_time(emu)?;
        for ptr in [lpCreationTime, lpLastAccessTime, lpLastWriteTime] {
            if ptr != 0 {
                api::write_qword(emu, ptr, timestamp)?;
            }
        }
        fail!(emu, ERROR_SUCCESS, true)
    }

    #[apihook("SetFileTime", argc = 4)]
    fn SetFileTime(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        fail!(emu, ERROR_SUCCESS, true)
    }

    #[apihook("CreateDirectory", argc = 2)]
    fn CreateDirectory(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<bool> {
        let &[lpPathName, _lpSecurityAttributes] = argv else { unreachable!() };
        if lpPathName != 0 {
            let target = emu.read_mem_string(lpPathName, ctx.get_char_width(), 0)?;
            ctx.arg("lpPathName").set_display(&target);
            FileManager::create_directory(emu, &target)?;
        }
        Ok(true)
    }

    #[apihook("RemoveDirectory", argc = 1)]
    fn RemoveDirectory(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<bool> {
        let &[lpPathName] = argv else { unreachable!() };
        if lpPathName != 0 {
            let target = emu.read_mem_string(lpPathName, ctx.get_char_width(), 0)?;
            ctx.arg("lpPathName").set_display(&target);
            FileManager::remove_directory(emu, &target)?;
        }
        Ok(true)
    }

    #[apihook("CopyFile", argc = 3)]
    fn CopyFile(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<bool> {
        let &[lpExistingFileName, lpNewFileName, bFailIfExists] = argv else { unreachable!() };
        let names = read_file_names(emu, ctx, lpExistingFileName, lpNewFileName)?;
        let Some((existing_name, new_name)) = names else { return Ok(false) };
        if bFailIfExists != 0 && FileManager::does_file_exist_by_path(emu, &new_name) {
            fail!(emu, ERROR_FILE_EXISTS, false);
        }
        if FileManager::copy_file(emu, &existing_name, &new_name)?.is_none() {
            fail!(emu, ERROR_FILE_NOT_FOUND, false);
        }
        Ok(true)
    }

    #[apihook("MoveFile", argc = 2)]
    fn MoveFile(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[lpExistingFileName, lpNewFileName] = argv else { unreachable!() };
        let names = read_file_names(emu, ctx, lpExistingFileName, lpNewFileName)?;
        let Some((existing_name, new_name)) = names else { return Ok(0) };
        if FileManager::move_file(emu, &existing_name, &new_name)?.is_none() {
            fail!(emu, ERROR_FILE_NOT_FOUND, 0);
        }
        fail!(emu, ERROR_SUCCESS, 1)
    }

    #[apihook("MoveFileEx", argc = 3)]
    fn MoveFileEx(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[lpExistingFileName, lpNewFileName, dwFlags] = argv else { unreachable!() };
        let cw = ctx.get_char_width();
        // The session manager does the move or delete at the next boot.
        if lpExistingFileName != 0 && dwFlags & MOVEFILE_DELAY_UNTIL_REBOOT != 0 {
            let existing_name = emu.read_mem_string(lpExistingFileName, cw, 0)?;
            ctx.arg("lpExistingFileName").set_display(existing_name);
            if lpNewFileName != 0 {
                let new_name = emu.read_mem_string(lpNewFileName, cw, 0)?;
                ctx.arg("lpNewFileName").set_display(new_name);
            }
            fail!(emu, ERROR_SUCCESS, 1);
        }
        if lpExistingFileName != 0 && lpNewFileName != 0 && dwFlags & MOVEFILE_REPLACE_EXISTING == 0 {
            let target = emu.read_mem_string(lpNewFileName, cw, 0)?;
            if emu.does_file_exist(&target) {
                let existing_name = emu.read_mem_string(lpExistingFileName, cw, 0)?;
                ctx.arg("lpExistingFileName").set_display(existing_name);
                ctx.arg("lpNewFileName").set_display(target);
                fail!(emu, ERROR_ALREADY_EXISTS, 0);
            }
        }
        Self::MoveFile(emu, &argv[..2], ctx)
    }

    #[apihook("CreateFile", argc = 7)]
    fn CreateFile(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<Option<u64>> {
        let &[
            lpFileName,
            dwDesiredAccess,
            _dwShareMode,
            _lpSecurityAttributes,
            dwCreationDisposition,
            _dwFlagsAndAttributes,
            _hTemplateFile,
        ] = argv
        else {
            unreachable!()
        };
        let invalid = get_max_int(emu);
        if lpFileName == 0 {
            return Ok(Some(invalid));
        }
        let target = emu.read_mem_string(lpFileName, ctx.get_char_width(), 0)?;
        ctx.arg("lpFileName").set_display(&target);
        let access = if dwDesiredAccess != 0 {
            decode_flags(&FILE_ACCESS_FLAGS::TABLE, dwDesiredAccess)
        } else {
            Vec::new()
        };
        ctx.arg("dwDesiredAccess").set_display(decode(&FILE_ACCESS_FLAGS::TABLE, dwDesiredAccess));
        let disposition = dwCreationDisposition as u32;
        let name = decode(&FILE_CREATION_DISPOSITION::TABLE, disposition.into());
        ctx.arg("dwCreationDisposition").set_display(&name);
        let names = vec![name];

        let pipe = FileManager::open_named_pipe(emu, &target, names.clone(), access.clone())?;
        let obj = emu.get_object_from_name(&target);
        if let Some(pipe) = pipe.filter(|pipe| *pipe != 0) {
            fail!(emu, ERROR_SUCCESS, Some(pipe));
        }
        if let Some(obj) = obj {
            return Ok(emu.get_object_handle(&obj));
        }
        let exists = if disposition == FILE_CREATION_DISPOSITION::CREATE_NEW {
            FileManager::does_file_exist_by_path(emu, &target)
        } else {
            emu.does_file_exist(&target)
        };
        // The last error, and the create and truncate options of an open. A call that fails has no options.
        let action = match (disposition, exists) {
            (FILE_CREATION_DISPOSITION::CREATE_ALWAYS, true) => {
                Some((windefs::ERROR_ALREADY_EXISTS, Some((true, false))))
            }
            (FILE_CREATION_DISPOSITION::CREATE_NEW, true) => Some((windefs::ERROR_FILE_EXISTS, None)),
            (FILE_CREATION_DISPOSITION::OPEN_ALWAYS, true) => {
                Some((windefs::ERROR_ALREADY_EXISTS, Some((false, false))))
            }
            (FILE_CREATION_DISPOSITION::OPEN_EXISTING, true) => {
                Some((windefs::ERROR_SUCCESS, Some((false, false))))
            }
            (FILE_CREATION_DISPOSITION::TRUNCATE_EXISTING, true) => {
                Some((windefs::ERROR_SUCCESS, Some((false, true))))
            }
            (
                FILE_CREATION_DISPOSITION::CREATE_ALWAYS
                | FILE_CREATION_DISPOSITION::CREATE_NEW
                | FILE_CREATION_DISPOSITION::OPEN_ALWAYS,
                false,
            ) => Some((windefs::ERROR_SUCCESS, Some((true, false)))),
            (
                FILE_CREATION_DISPOSITION::OPEN_EXISTING | FILE_CREATION_DISPOSITION::TRUNCATE_EXISTING,
                false,
            ) => Some((windefs::ERROR_FILE_NOT_FOUND, None)),
            _ => None,
        };
        let mut hnd = Some(invalid);
        if let Some((error, options)) = action {
            emu.set_last_error(error)?;
            if let Some((create, truncate)) = options {
                let options = OpenOptions { create, truncate, disposition: names, access };
                hnd = emu.file_open(&target, options)?;
            } else {
                FileManager::record_open(emu, &target, EventType::FileOpen, None, names, access)?;
            }
        }
        let append = u64::from(FILE_ACCESS_FLAGS::FILE_APPEND_DATA);
        let write_access = FILE_ACCESS_FLAGS::FILE_WRITE_DATA
            | FILE_ACCESS_FLAGS::GENERIC_WRITE
            | FILE_ACCESS_FLAGS::GENERIC_ALL;
        if let Some(file) = hnd.filter(|hnd| *hnd != 0).and_then(|hnd| api::get_file(emu, hnd))
            && dwDesiredAccess & append != 0
            && dwDesiredAccess & u64::from(write_access) == 0
        {
            file.borrow_mut().append = true;
        }
        Ok(hnd)
    }

    /// The handler deletes a file with the read-only attribute, and Windows does not.
    #[apihook("DeleteFile", argc = 1)]
    fn DeleteFile(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[lpFileName] = argv else { unreachable!() };
        if lpFileName == 0 {
            fail!(emu, ERROR_PATH_NOT_FOUND, 0);
        }
        let target = emu.read_mem_string(lpFileName, ctx.get_char_width(), 0)?;
        ctx.arg("lpFileName").set_display(&target);
        if emu.does_file_exist(&target) {
            FileManager::delete_file(emu, &target)?;
            return Ok(1);
        }
        fail!(emu, ERROR_FILE_NOT_FOUND, 0)
    }

    #[apihook("ReadFile", argc = 5)]
    fn ReadFile(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        let &[hFile, lpBuffer, nNumberOfBytesToRead, lpNumberOfBytesRead, _lpOverlapped] = argv else {
            unreachable!()
        };
        if lpNumberOfBytesRead != 0 {
            api::write_dword(emu, lpNumberOfBytesRead, 0)?;
        }
        // SetStdHandle can make a file handle the standard input, so the table comes first
        let is_stdin = emu.get_current_process().is_some_and(|proc| proc.borrow().stdin() == hFile);
        if is_stdin && !emu.with_handle_table(|table| table.contains(hFile)) {
            // The console has no input, so a read gets the end of input
            fail!(emu, ERROR_SUCCESS, true);
        }
        let Some(file) = emu.get_handle_object::<Shared<File>>(hFile) else {
            fail!(emu, ERROR_INVALID_HANDLE, false);
        };
        let is_pipe = file.borrow().is_pipe();
        let data = if is_pipe || lpBuffer == 0 {
            file.borrow_mut().get_data(nNumberOfBytesToRead)?
        } else {
            FileManager::read_file(emu, &file, nNumberOfBytesToRead, lpBuffer)?
        };
        if lpBuffer != 0 && !(is_pipe && data.is_empty()) {
            api::mem_write(emu, lpBuffer, &data)?;
            if lpNumberOfBytesRead != 0 {
                api::write_dword(emu, lpNumberOfBytesRead, data.len() as u32)?;
            }
        }
        if is_pipe {
            fail!(emu, ERROR_SUCCESS, !data.is_empty());
        }
        if lpBuffer == 0 {
            return Ok(false);
        }
        fail!(emu, ERROR_SUCCESS, true)
    }

    #[apihook("WriteFile", argc = 5)]
    fn WriteFile(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[hFile, lpBuffer, nNumberOfBytesToWrite, lpNumberOfBytesWritten, _lpOverlapped] = argv else {
            unreachable!()
        };
        let mut data = Vec::new();
        if lpBuffer != 0 && nNumberOfBytesToWrite != 0 {
            data = emu.mem_read(lpBuffer, nNumberOfBytesToWrite as usize)?;
        }
        if lpNumberOfBytesWritten != 0 {
            api::write_dword(emu, lpNumberOfBytesWritten, 0)?;
        }
        // SetStdHandle can make a file handle the standard output, so the table comes first
        let is_output = emu.get_current_process().is_some_and(|proc| {
            let proc = proc.borrow();
            [proc.stdout(), proc.stderr()].contains(&hFile)
        });
        if !is_output || emu.with_handle_table(|table| table.contains(hFile)) {
            let Some(file) = emu.get_handle_object::<Shared<File>>(hFile) else {
                fail!(emu, ERROR_INVALID_HANDLE, 0);
            };
            let is_pipe = file.borrow().is_pipe();
            if is_pipe && !data.is_empty() {
                file.borrow_mut().add_data(&data)?;
            } else if !data.is_empty() {
                FileManager::write_file(emu, &file, &data, lpBuffer, false)?;
                let data_hex: String = data.iter().take(0x10).map(|byte| format!("{byte:02x}")).collect();
                ctx.arg("lpBuffer").set_display(format!("{lpBuffer:#x} ({data_hex})"));
            }
        }
        if lpNumberOfBytesWritten != 0 {
            api::write_dword(emu, lpNumberOfBytesWritten, data.len() as u32)?;
        }
        fail!(emu, ERROR_SUCCESS, 1)
    }

    #[apihook("SetFilePointer", argc = 4)]
    fn SetFilePointer(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[hFile, lDistanceToMove, lpDistanceToMoveHigh, dwMoveMethod] = argv else { unreachable!() };
        let Some(file) = api::get_file(emu, hFile) else {
            fail!(emu, ERROR_INVALID_HANDLE, windefs::INVALID_SET_FILE_POINTER);
        };
        let distance = if lpDistanceToMoveHigh != 0 {
            let high = u64::from(read_dword(emu, lpDistanceToMoveHigh)?);
            (high << 32 | u64::from(lDistanceToMove as u32)) as i64
        } else {
            (lDistanceToMove as i32).into()
        };
        let Some(position) = move_file_pointer(emu, &file, distance, dwMoveMethod)? else {
            return Ok(windefs::INVALID_SET_FILE_POINTER);
        };
        if lpDistanceToMoveHigh != 0 {
            api::write_dword(emu, lpDistanceToMoveHigh, (position >> 32) as u32)?;
        }
        fail!(emu, ERROR_SUCCESS, position as u32)
    }

    /// The distance takes two stack slots on x86 and one register on x64, where the fifth slot is unused.
    #[apihook("SetFilePointerEx", argc = 5)]
    fn SetFilePointerEx(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        let (hFile, distance, lpNewFilePointer, dwMoveMethod) = if emu.get_ptr_size() == 4 {
            (argv[0], argv[2] << 32 | argv[1], argv[3], argv[4])
        } else {
            (argv[0], argv[1], argv[2], argv[3])
        };
        let Some(file) = api::get_file(emu, hFile) else { fail!(emu, ERROR_INVALID_HANDLE, false) };
        let Some(position) = move_file_pointer(emu, &file, distance as i64, dwMoveMethod)? else {
            return Ok(false);
        };
        if lpNewFilePointer != 0 {
            api::write_qword(emu, lpNewFilePointer, position)?;
        }
        fail!(emu, ERROR_SUCCESS, true)
    }

    #[apihook("GetFileSize", argc = 2)]
    fn GetFileSize(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[hFile, lpFileSizeHigh] = argv else { unreachable!() };
        let Some(file) = api::get_file(emu, hFile) else {
            fail!(emu, ERROR_INVALID_HANDLE, windefs::INVALID_FILE_SIZE);
        };
        let full_size = file.borrow_mut().get_size()?;
        if lpFileSizeHigh != 0 {
            api::write_dword(emu, lpFileSizeHigh, (full_size >> 32) as u32)?;
        }
        fail!(emu, ERROR_SUCCESS, full_size as u32)
    }

    #[apihook("GetFileSizeEx", argc = 2)]
    fn GetFileSizeEx(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[hFile, lpFileSize] = argv else { unreachable!() };
        let Some(file) = api::get_file(emu, hFile) else { fail!(emu, ERROR_INVALID_HANDLE, 0) };
        let full_size = file.borrow_mut().get_size()?;
        if lpFileSize != 0 {
            api::write_qword(emu, lpFileSize, full_size)?;
        }
        fail!(emu, ERROR_SUCCESS, 1)
    }

    #[apihook("CloseHandle", argc = 1)]
    fn CloseHandle(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[hObject] = argv else { unreachable!() };
        if RegistryManager::get_key_from_handle(emu, hObject).is_some() {
            fail!(emu, ERROR_INVALID_HANDLE, 0);
        }
        if !is_std_handle(emu, hObject) && !emu.close_handle(hObject) {
            fail!(emu, ERROR_INVALID_HANDLE, 0);
        }
        fail!(emu, ERROR_SUCCESS, 1)
    }

    #[apihook("SetEndOfFile", argc = 1)]
    fn SetEndOfFile(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        Ok(true)
    }

    #[apihook("IsDebuggerPresent", argc = 0)]
    fn IsDebuggerPresent(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        Ok(false)
    }

    #[apihook("GetVolumeInformation", argc = 8)]
    fn GetVolumeInformation(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<bool> {
        let &[
            lpRootPathName,
            lpVolumeNameBuffer,
            nVolumeNameSize,
            lpVolumeSerialNumber,
            lpMaximumComponentLength,
            lpFileSystemFlags,
            lpFileSystemNameBuffer,
            nFileSystemNameSize,
        ] = argv
        else {
            unreachable!()
        };
        let cw = ctx.get_char_width();
        if lpRootPathName != 0 {
            let root_name = emu.read_mem_string(lpRootPathName, cw, 0)?;
            ctx.arg("lpRootPathName").set_display(root_name);
        }
        if lpVolumeNameBuffer != 0 && nVolumeNameSize != 0 {
            emu.write_mem_string("", lpVolumeNameBuffer, cw)?;
        }
        let values = [
            (lpVolumeSerialNumber, VOLUME_SERIAL_NUMBER),
            (lpMaximumComponentLength, 255),
            (lpFileSystemFlags, 0x03E706FF),
        ];
        for (ptr, value) in values {
            if ptr != 0 {
                api::write_dword(emu, ptr, value)?;
            }
        }
        if lpFileSystemNameBuffer != 0 && nFileSystemNameSize > 4 {
            emu.write_mem_string("NTFS", lpFileSystemNameBuffer, cw)?;
        }
        Ok(true)
    }

    #[apihook("CreateEvent", argc = 4)]
    fn CreateEvent(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[_lpEventAttributes, bManualReset, bInitialState, lpName] = argv else { unreachable!() };
        create_event(emu, lpName, bManualReset != 0, bInitialState != 0, ctx)
    }

    #[apihook("CreateEventEx", argc = 4)]
    fn CreateEventEx(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[_lpEventAttributes, lpName, dwFlags, _dwDesiredAccess] = argv else { unreachable!() };
        let manual_reset = dwFlags & u64::from(windefs::CREATE_EVENT_MANUAL_RESET) != 0;
        let initial_set = dwFlags & u64::from(windefs::CREATE_EVENT_INITIAL_SET) != 0;
        create_event(emu, lpName, manual_reset, initial_set, ctx)
    }

    #[apihook("CreateWaitableTimer", argc = 3)]
    fn CreateWaitableTimer(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[_lpTimerAttributes, bManualReset, lpTimerName] = argv else { unreachable!() };
        create_waitable_timer(emu, ctx, lpTimerName, bManualReset != 0, ctx.get_char_width())
    }

    #[apihook("CreateWaitableTimerEx", argc = 4)]
    fn CreateWaitableTimerEx(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[_lpTimerAttributes, lpTimerName, dwFlags, _dwDesiredAccess] = argv else { unreachable!() };
        let manual_reset = dwFlags & CREATE_WAITABLE_TIMER_MANUAL_RESET != 0;
        create_waitable_timer(emu, ctx, lpTimerName, manual_reset, ctx.get_char_width())
    }

    #[apihook("OpenWaitableTimer", argc = 3)]
    fn OpenWaitableTimer(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[_dwDesiredAccess, _bInheritHandle, lpTimerName] = argv else { unreachable!() };
        let (_, obj) = read_object_name(emu, ctx, "lpTimerName", lpTimerName, ctx.get_char_width())?;
        let Some(obj) = obj else { fail!(emu, ERROR_PATH_NOT_FOUND, 0) };
        let hnd = emu.get_object_handle(&obj).unwrap_or(0);
        fail!(emu, ERROR_ALREADY_EXISTS, hnd)
    }

    /// A due time of 0 or less, which is a relative time, signals the timer immediately. A timer with an absolute due
    /// time stays non-signaled. The handler ignores the period and the completion routine.
    #[apihook("SetWaitableTimer", argc = 6)]
    fn SetWaitableTimer(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        let &[hTimer, lpDueTime, _lPeriod, _pfnCompletionRoutine, _lpArgToCompletionRoutine, _fResume] = argv
        else {
            unreachable!()
        };
        let Some(timer) = emu.get_handle_object::<Shared<Event>>(hTimer) else {
            fail!(emu, ERROR_INVALID_HANDLE, false);
        };
        if lpDueTime == 0 {
            fail!(emu, ERROR_INVALID_PARAMETER, false);
        }
        let Ok(due) = emu.read_u64(lpDueTime) else { fail!(emu, ERROR_NOACCESS, false) };
        if due as i64 <= 0 {
            timer.borrow_mut().signaled = true;
        }
        fail!(emu, ERROR_SUCCESS, true)
    }

    #[apihook("CancelWaitableTimer", argc = 1)]
    fn CancelWaitableTimer(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        let &[hTimer] = argv else { unreachable!() };
        if !signal_event(emu, hTimer, false)? {
            return Ok(false);
        }
        fail!(emu, ERROR_SUCCESS, true)
    }

    #[apihook("OpenEvent", argc = 3)]
    fn OpenEvent(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[_dwDesiredAccess, _bInheritHandle, lpName] = argv else { unreachable!() };
        open_named_object(emu, ctx, lpName)
    }

    #[apihook("SetEvent", argc = 1)]
    fn SetEvent(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        let &[hEvent] = argv else { unreachable!() };
        if !signal_event(emu, hEvent, true)? {
            return Ok(false);
        }
        fail!(emu, ERROR_SUCCESS, true)
    }

    #[apihook("PulseEvent", argc = 1)]
    fn PulseEvent(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        let &[hEvent] = argv else { unreachable!() };
        signal_event(emu, hEvent, false)
    }

    #[apihook("SetUnhandledExceptionFilter", argc = 1)]
    fn SetUnhandledExceptionFilter(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        let &[lpTopLevelExceptionFilter] = argv else { unreachable!() };
        emu.set_unhandled_exception_handler(lpTopLevelExceptionFilter);
        Ok(0)
    }

    #[apihook("DeleteCriticalSection", argc = 1)]
    fn DeleteCriticalSection(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    #[apihook("FlsFree", argc = 1)]
    fn FlsFree(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        Ok(true)
    }

    /// Speakeasy does not reuse TLS indexes, so TlsFree does nothing.
    #[apihook("TlsFree", argc = 1)]
    fn TlsFree(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        Ok(true)
    }

    #[apihook("ProcessIdToSessionId", argc = 2)]
    fn ProcessIdToSessionId(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        let &[dwProcessId, pSessionId] = argv else { unreachable!() };
        let mut processes = emu.get_processes().iter();
        let proc = processes.find(|proc| u64::from(proc.borrow().id) == dwProcessId).cloned();
        let Some(proc) = proc.filter(|_| pSessionId != 0) else {
            fail!(emu, ERROR_INVALID_PARAMETER, false);
        };
        let session = proc.borrow().session;
        api::write_dword(emu, pSessionId, session)?;
        Ok(true)
    }

    #[apihook("InitializeCriticalSectionEx", argc = 3)]
    fn InitializeCriticalSectionEx(
        emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<bool> {
        fail!(emu, ERROR_SUCCESS, true)
    }

    #[apihook("InitializeCriticalSection", argc = 1)]
    fn InitializeCriticalSection(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        emu.set_last_error(windefs::ERROR_SUCCESS)
    }

    #[apihook("GetOEMCP", argc = 0)]
    fn GetOEMCP(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(codepage::OEM_CODE_PAGE)
    }

    #[apihook("GlobalLock", argc = 1)]
    fn GlobalLock(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[hMem] = argv else { unreachable!() };
        fail!(emu, ERROR_SUCCESS, hMem)
    }

    #[apihook("LocalLock", argc = 1)]
    fn LocalLock(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[hMem] = argv else { unreachable!() };
        fail!(emu, ERROR_SUCCESS, hMem)
    }

    #[apihook("HeapDestroy", argc = 1)]
    fn HeapDestroy(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        Ok(true)
    }

    #[apihook("InitializeSListHead", argc = 1)]
    fn InitializeSListHead(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        let &[ListHead] = argv else { unreachable!() };
        api::mem_write(emu, ListHead, &[0; 8])
    }

    /// Speakeasy does not count module references and does not unload modules, so DllMain does not get
    /// DLL_PROCESS_DETACH.
    #[apihook("FreeLibrary", argc = 1)]
    fn FreeLibrary(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        Ok(true)
    }

    /// Speakeasy models only events. A wait on another object succeeds, except with a timeout of 1 ms, which times out.
    #[apihook("WaitForSingleObject", argc = 2)]
    fn WaitForSingleObject(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[hHandle, dwMilliseconds] = argv else { unreachable!() };
        if !is_std_handle(emu, hHandle) {
            let Some(obj) = emu.get_object_from_handle(hHandle) else {
                fail!(emu, ERROR_INVALID_HANDLE, windefs::WAIT_FAILED);
            };
            if let Object::Event(event) = obj {
                return wait_for_events(emu, &[event], false, dwMilliseconds);
            }
        }
        Ok(if dwMilliseconds == 1 { windefs::WAIT_TIMEOUT } else { windefs::WAIT_OBJECT_0 })
    }

    #[apihook("GetConsoleMode", argc = 2)]
    fn GetConsoleMode(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        const ENABLE_INPUT_MODES: u32 = 0x1F7;
        const ENABLE_OUTPUT_MODES: u32 = 0x3;
        let &[hConsoleHandle, lpMode] = argv else { unreachable!() };
        let is_input = current_process(emu)?.borrow().stdin() == hConsoleHandle;
        if lpMode != 0 {
            api::write_dword(emu, lpMode, if is_input { ENABLE_INPUT_MODES } else { ENABLE_OUTPUT_MODES })?;
        }
        Ok(true)
    }

    #[apihook("GetConsoleCP", argc = 0)]
    fn GetConsoleCP(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(codepage::OEM_CODE_PAGE)
    }

    #[apihook("GetConsoleOutputCP", argc = 0)]
    fn GetConsoleOutputCP(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(codepage::OEM_CODE_PAGE)
    }

    #[apihook("WriteConsole", argc = 5)]
    fn WriteConsole(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<bool> {
        let &[_hConsoleOutput, lpBuffer, nNumberOfCharsToWrite, lpNumberOfCharsWritten, _lpReserved] = argv
        else {
            unreachable!()
        };
        let cw = ctx.get_char_width();
        if lpBuffer != 0 && nNumberOfCharsToWrite != 0 {
            let data = emu.mem_read(lpBuffer, nNumberOfCharsToWrite.saturating_mul(cw as u64) as usize)?;
            ctx.arg("lpBuffer").set_display(text::quote(&api::decode_string(&data, cw)?));
        }
        if lpNumberOfCharsWritten != 0 {
            api::write_dword(emu, lpNumberOfCharsWritten, nNumberOfCharsToWrite as u32)?;
        }
        Ok(true)
    }

    #[apihook("HeapSetInformation", argc = 4)]
    fn HeapSetInformation(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        Ok(true)
    }

    #[apihook("SetErrorMode", argc = 1)]
    fn SetErrorMode(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(0)
    }

    #[apihook("GetErrorMode", argc = 0)]
    fn GetErrorMode(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(0)
    }

    #[apihook("WerGetFlags", argc = 2)]
    fn WerGetFlags(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[_hProcess, pdwFlags] = argv else { unreachable!() };
        if pdwFlags != 0 {
            api::write_dword(emu, pdwFlags, 0)?;
        }
        Ok(windefs::S_OK)
    }

    #[apihook("WerSetFlags", argc = 1)]
    fn WerSetFlags(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(windefs::S_OK)
    }

    #[apihook("InterlockedCompareExchange", argc = 3)]
    fn InterlockedCompareExchange(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[Destination, ExChange, Comperand] = argv else { unreachable!() };
        let dest = read_dword(emu, Destination)?;
        if u64::from(dest) == Comperand {
            api::write_dword(emu, Destination, ExChange as u32)?;
        }
        Ok(dest)
    }

    #[apihook("InterlockedExchange", argc = 2)]
    fn InterlockedExchange(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[Target, Value] = argv else { unreachable!() };
        let tgt = read_dword(emu, Target)?;
        let Ok(val) = u32::try_from(Value) else { bail!(Value, "int too big to convert") };
        api::write_dword(emu, Target, val)?;
        Ok(tgt)
    }

    #[apihook("CreateNamedPipe", argc = 8)]
    fn CreateNamedPipe(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[
            lpName,
            dwOpenMode,
            _dwPipeMode,
            nMaxInstances,
            nOutBufferSize,
            nInBufferSize,
            _nDefaultTimeOut,
            _lpSecurityAttributes,
        ] = argv
        else {
            unreachable!()
        };
        let mut pipe_name = String::new();
        if lpName != 0 {
            pipe_name = emu.read_mem_string(lpName, ctx.get_char_width(), 0)?;
            ctx.arg("lpName").set_display(&pipe_name);
        }
        let hnd = FileManager::pipe_open(
            emu,
            &pipe_name,
            dwOpenMode as u32,
            nMaxInstances as u32,
            nOutBufferSize as u32,
            nInBufferSize as u32,
        );
        Ok(if hnd == 0 { get_max_int(emu) } else { hnd })
    }

    #[apihook("CreatePipe", argc = 4)]
    fn CreatePipe(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[hReadPipe, hWritePipe, _lpPipeAttributes, nSize] = argv else { unreachable!() };
        if hReadPipe == 0 || hWritePipe == 0 {
            fail!(emu, ERROR_INVALID_PARAMETER, 0);
        }
        let hread = FileManager::pipe_open(emu, "", 0, 1, nSize as u32, nSize as u32);
        let Some(pipe) = emu.get_object_from_handle(hread).filter(|_| hread != 0) else {
            fail!(emu, ERROR_INVALID_HANDLE, 0);
        };
        let hwrite = emu.new_handle(pipe);
        api::write_ptr(emu, hReadPipe, hread)?;
        api::write_ptr(emu, hWritePipe, hwrite)?;
        fail!(emu, ERROR_SUCCESS, 1)
    }

    #[apihook("PeekNamedPipe", argc = 6)]
    fn PeekNamedPipe(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[hNamedPipe, _lpBuffer, _nBufferSize, lpBytesRead, lpTotalBytesAvail, lpBytesLeftThisMessage] =
            argv
        else {
            unreachable!()
        };
        if FileManager::get_pipe(emu, hNamedPipe).is_none() {
            fail!(emu, ERROR_INVALID_HANDLE, 0);
        }
        for ptr in [lpBytesRead, lpTotalBytesAvail, lpBytesLeftThisMessage] {
            if ptr != 0 {
                api::write_dword(emu, ptr, 0)?;
            }
        }
        fail!(emu, ERROR_SUCCESS, 1)
    }

    #[apihook("ConnectNamedPipe", argc = 2)]
    fn ConnectNamedPipe(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        let &[hNamedPipe, _lpOverlapped] = argv else { unreachable!() };
        if FileManager::get_pipe(emu, hNamedPipe).is_none() {
            fail!(emu, ERROR_INVALID_HANDLE, false);
        }
        Ok(true)
    }

    #[apihook("DisconnectNamedPipe", argc = 1)]
    fn DisconnectNamedPipe(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        let &[hNamedPipe] = argv else { unreachable!() };
        if FileManager::get_pipe(emu, hNamedPipe).is_none() {
            fail!(emu, ERROR_INVALID_HANDLE, false);
        }
        Ok(true)
    }

    /// The handler gives the en-US values for each LCID, but only for the LCTYPEs in EN_US_LOCALE_STRINGS. For other
    /// LCTYPEs it fails with ERROR_INVALID_FLAGS, also when Windows has a value for them.
    #[apihook("GetLocaleInfo", argc = 4)]
    fn GetLocaleInfo(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        const LOCALE_FLAGS: u32 =
            k32defs::LOCALE_NOUSEROVERRIDE | k32defs::LOCALE_USE_CP_ACP | k32defs::LOCALE_RETURN_NUMBER;
        let &[Locale, LCType, lpLCData, cchData] = argv else { unreachable!() };
        let cw = ctx.get_char_width();
        let lctype = LCType & !u64::from(LOCALE_FLAGS);
        ctx.arg("Locale").set_display(decode(&LCID::TABLE, Locale));
        ctx.arg("LCType").set_display(decode(&LCTYPE::TABLE, lctype));
        let data = if LCType & u64::from(k32defs::LOCALE_RETURN_NUMBER) != 0 {
            let number = EN_US_LOCALE_NUMBERS.iter().find(|(entry, _)| u64::from(*entry) == lctype);
            number.map(|(_, number)| number.to_le_bytes().to_vec())
        } else {
            let text = EN_US_LOCALE_STRINGS.iter().find(|(entry, _)| u64::from(*entry) == lctype);
            text.map(|(_, text)| encode_terminated(text, cw)).transpose()?
        };
        let Some(data) = data else { fail!(emu, ERROR_INVALID_FLAGS, 0) };
        let length = (data.len() / cw) as u64;
        if cchData != 0 {
            if cchData < length {
                fail!(emu, ERROR_INSUFFICIENT_BUFFER, 0);
            }
            api::mem_write(emu, lpLCData, &data)?;
        }
        Ok(length)
    }

    #[apihook("IsWow64Process", argc = 2)]
    fn IsWow64Process(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        let &[_hProcess, Wow64Process] = argv else { unreachable!() };
        if Wow64Process != 0 {
            api::write_dword(emu, Wow64Process, 0)?;
        }
        Ok(Wow64Process != 0)
    }

    #[apihook("IsWow64Process2", argc = 3)]
    fn IsWow64Process2(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        let &[_hProcess, pProcessMachine, pNativeMachine] = argv else { unreachable!() };
        api::mem_write(emu, pProcessMachine, &(windefs::IMAGE_FILE_MACHINE_UNKNOWN as u16).to_le_bytes())?;
        if pNativeMachine != 0 {
            let machine = emu.get_native_machine();
            api::mem_write(emu, pNativeMachine, &machine.to_le_bytes())?;
        }
        Ok(true)
    }

    /// Windows checks both arguments for NULL before it queries the process, so a NULL handle gives
    /// ERROR_INVALID_PARAMETER and not ERROR_INVALID_HANDLE.
    #[apihook("CheckRemoteDebuggerPresent", argc = 2)]
    fn CheckRemoteDebuggerPresent(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<bool> {
        let &[hProcess, pbDebuggerPresent] = argv else { unreachable!() };
        if hProcess == 0 || pbDebuggerPresent == 0 {
            fail!(emu, ERROR_INVALID_PARAMETER, false);
        }
        if get_process(emu, hProcess).is_none() {
            fail!(emu, ERROR_INVALID_HANDLE, false);
        }
        api::write_dword(emu, pbDebuggerPresent, 0)?;
        Ok(true)
    }

    #[apihook("GetComputerName", argc = 2)]
    fn GetComputerName(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<bool> {
        let &[lpBuffer, nSize] = argv else { unreachable!() };
        let host = emu.config.system.hostname.clone();
        let length = count_chars(&host) as u32;
        let size = read_dword(emu, nSize)?;
        if lpBuffer == 0 || size <= length {
            api::write_dword(emu, nSize, length + 1)?;
            fail!(emu, ERROR_BUFFER_OVERFLOW, false);
        }
        emu.write_mem_string(&host, lpBuffer, ctx.get_char_width())?;
        api::write_dword(emu, nSize, length)?;
        ctx.arg("lpBuffer").set_display(host);
        Ok(true)
    }

    #[apihook("GetVersionEx", argc = 1)]
    fn GetVersionEx(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[lpVersionInformation] = argv else { unreachable!() };
        let (ptr_size, cw) = (emu.get_ptr_size(), ctx.get_char_width());
        let config = emu.config.clone();
        let ver = &config.system.os_ver;
        let [major, minor, build] = [ver.major, ver.minor, ver.build].map(|value| value.unwrap_or(0));
        let mut osver = k32defs::OSVERSIONINFOEX::new(ptr_size, cw);
        if read_dword(emu, lpVersionInformation)? as usize == osver.sizeof() {
            emu.mem_cast(&mut osver, lpVersionInformation)?;
            osver.dwMajorVersion = major as u32;
            osver.dwMinorVersion = minor as u32;
            osver.dwBuildNumber = build as u32;
            osver.dwPlatformId = windefs::VER_PLATFORM_WIN32_NT;
            osver.wServicePackMajor = get_service_pack(build);
            osver.wServicePackMinor = 0;
            osver.wSuiteMask = 0;
            osver.wProductType = windefs::VER_NT_WORKSTATION as u8;
            api::mem_write(emu, lpVersionInformation, &osver.get_bytes())?;
            return Ok(1);
        }
        let mut osver = k32defs::OSVERSIONINFO::new(ptr_size, cw);
        emu.mem_cast(&mut osver, lpVersionInformation)?;
        osver.dwMajorVersion = major as u32;
        osver.dwMinorVersion = minor as u32;
        osver.dwBuildNumber = build as u32;
        osver.dwPlatformId = windefs::VER_PLATFORM_WIN32_NT;
        api::mem_write(emu, lpVersionInformation, &osver.get_bytes())?;
        Ok(1)
    }

    #[apihook("GetEnvironmentVariable", argc = 3)]
    fn GetEnvironmentVariable(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[lpName, lpBuffer, nSize] = argv else { unreachable!() };
        let cw = ctx.get_char_width();
        let name = emu.read_mem_string(lpName, cw, 0)?;
        ctx.arg("lpName").set_display(&name);
        let Some(var) = emu.get_env().shift_remove(&name.to_lowercase()) else {
            fail!(emu, ERROR_ENVVAR_NOT_FOUND, 0);
        };
        let length = count_chars(&var);
        if lpBuffer == 0 || nSize <= length {
            return Ok(length + 1);
        }
        emu.write_mem_string(&var, lpBuffer, cw)?;
        Ok(length)
    }

    #[apihook("GetCurrentPackageId", argc = 2)]
    fn GetCurrentPackageId(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        get_no_package(emu, argv[0])
    }

    #[apihook("GetCurrentPackageFamilyName", argc = 2)]
    fn GetCurrentPackageFamilyName(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        get_no_package(emu, argv[0])
    }

    #[apihook("GetCurrentPackageFullName", argc = 2)]
    fn GetCurrentPackageFullName(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        get_no_package(emu, argv[0])
    }

    #[apihook("GetCurrentPackagePath", argc = 2)]
    fn GetCurrentPackagePath(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        get_no_package(emu, argv[0])
    }

    #[apihook("AreFileApisANSI", argc = 0)]
    fn AreFileApisANSI(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        Ok(true)
    }

    #[apihook("FindFirstFileEx", argc = 6)]
    fn FindFirstFileEx(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[lpFileName, _fInfoLevelId, lpFindFileData, _fSearchOp, _lpSearchFilter, _dwAdditionalFlags] =
            argv
        else {
            unreachable!()
        };
        Self::FindFirstFile(emu, &[lpFileName, lpFindFileData], ctx)
    }

    #[apihook("FindFirstFile", argc = 2)]
    fn FindFirstFile(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[lpFileName, lpFindFileData] = argv else { unreachable!() };
        let cw = ctx.get_char_width();
        if lpFileName == 0 || lpFindFileData == 0 {
            return Ok(get_max_int(emu));
        }
        let mut search = emu.read_mem_string(lpFileName, cw, 0)?;
        ctx.arg("lpFileName").set_display(&search);
        if search.starts_with("\\\\?\\") {
            search = search.replace("\\\\?\\", "");
        }
        let mut files = emu.fileman.find_matching_entries(&search).into_iter();
        let first = files.next();
        let hnd = state(emu).find_files.new_handle(FileFind { files: Shared::new(files) });
        let Some((name, is_dir)) = first else {
            state(emu).find_files.close(hnd);
            fail!(emu, ERROR_FILE_NOT_FOUND, get_max_int(emu));
        };
        write_find_data(emu, lpFindFileData, &name, is_dir, cw)?;
        Ok(hnd)
    }

    #[apihook("FindNextFile", argc = 2)]
    fn FindNextFile(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[hFindFile, lpFindFileData] = argv else { unreachable!() };
        let search = state(emu).find_files.get(hFindFile);
        let Some(search) = search.filter(|_| hFindFile != 0 && lpFindFileData != 0) else {
            fail!(emu, ERROR_INVALID_HANDLE, 0);
        };
        let next = search.files.borrow_mut().next();
        let Some((name, is_dir)) = next else { fail!(emu, ERROR_NO_MORE_FILES, 0) };
        ctx.arg("lpFindFileData").set_display(&name);
        write_find_data(emu, lpFindFileData, &name, is_dir, ctx.get_char_width())?;
        Ok(1)
    }

    #[apihook("FindClose", argc = 1)]
    fn FindClose(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        let &[hFindFile] = argv else { unreachable!() };
        if state(emu).find_files.close(hFindFile).is_none() {
            fail!(emu, ERROR_INVALID_HANDLE, false);
        }
        Ok(true)
    }

    #[apihook("GetSystemTimes", argc = 3)]
    fn GetSystemTimes(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        let times = (state(emu).tick_counter as u64).wrapping_mul(10000);
        for ptr in argv {
            if *ptr != 0 {
                api::write_qword(emu, *ptr, times)?;
            }
        }
        Ok(true)
    }

    #[apihook("GetThreadContext", argc = 2)]
    fn GetThreadContext(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        let &[hThread, lpContext] = argv else { unreachable!() };
        let Some(thread) = get_thread(emu, hThread) else { fail!(emu, ERROR_INVALID_HANDLE, false) };
        // Fill only the sections that ContextFlags asks for. The registers of the current thread are live.
        let mut target = seh::read_context(emu, lpContext)?;
        let is_current = emu.get_current_thread().as_ref() == Some(&thread);
        let mut source =
            if is_current { emu.get_thread_context(None)? } else { get_stored_context(emu, &thread)? };
        thread_context::get_debug_registers(&thread.borrow(), &mut source);
        let flags = target.flags();
        thread_context::copy_sections(&source, &mut target, flags);
        if !is_current {
            thread.borrow_mut().ctx = Some(source);
        }
        api::mem_write(emu, lpContext, &target.get_bytes())?;
        Ok(true)
    }

    #[apihook("SetThreadContext", argc = 2)]
    fn SetThreadContext(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        let &[hThread, lpContext] = argv else { unreachable!() };
        let Some(thread) = get_thread(emu, hThread) else { fail!(emu, ERROR_INVALID_HANDLE, false) };
        if lpContext == 0 {
            return Ok(true);
        }
        // Change only the sections that ContextFlags selects.
        let context = seh::read_context(emu, lpContext)?;
        let mut stored = get_stored_context(emu, &thread)?;
        thread_context::copy_sections(&context, &mut stored, context.flags());
        thread.borrow_mut().ctx = Some(stored);
        if thread_context::has(context.flags(), thread_context::CONTEXT_DEBUG_REGISTERS) {
            emu.set_debug_registers(&thread, &context);
        }
        set_process_modified(&thread);
        Ok(true)
    }

    #[apihook("Wow64SetThreadContext", argc = 2)]
    fn Wow64SetThreadContext(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        let &[hThread, lpContext] = argv else { unreachable!() };
        let Some(thread) = get_thread(emu, hThread) else { fail!(emu, ERROR_INVALID_HANDLE, false) };
        if lpContext == 0 {
            return Ok(true);
        }
        if !emu.is_x64() {
            let mut context = thread_context::Context::new(false);
            let data = emu.mem_read(lpContext, context.sizeof())?;
            context.cast(&data);
            thread.borrow_mut().ctx = Some(context);
        }
        set_process_modified(&thread);
        Ok(true)
    }

    /// The handler reads both times, but it does not compare them: each pair of times is equal.
    #[apihook("CompareFileTime", argc = 2)]
    fn CompareFileTime(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<i32> {
        let &[lpFileTime1, lpFileTime2] = argv else { unreachable!() };
        emu.read_u64(lpFileTime1)?;
        emu.read_u64(lpFileTime2)?;
        Ok(0)
    }

    #[apihook("FindResource", argc = 3)]
    fn FindResource(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[hModule, lpName, lpType] = argv else { unreachable!() };
        find_resource_entry(emu, ctx, hModule, lpName, lpType)
    }

    #[apihook("FindResourceEx", argc = 4)]
    fn FindResourceEx(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[hModule, lpType, lpName, _wLanguage] = argv else { unreachable!() };
        find_resource_entry(emu, ctx, hModule, lpName, lpType)
    }

    #[apihook("LoadResource", argc = 2)]
    fn LoadResource(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[hModule, hResInfo] = argv else { unreachable!() };
        if hResInfo == 0 {
            fail!(emu, ERROR_INVALID_PARAMETER, 0);
        }
        let Some(pe) = get_resource_module(emu, hModule) else { return Ok(0) };
        let base = pe.borrow().base;
        Ok(base + u64::from(read_dword(emu, hResInfo)?))
    }

    #[apihook("LockResource", argc = 1)]
    fn LockResource(_emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[hResData] = argv else { unreachable!() };
        Ok(hResData)
    }

    #[apihook("SizeofResource", argc = 2)]
    fn SizeofResource(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[_hModule, hResInfo] = argv else { unreachable!() };
        if hResInfo == 0 {
            fail!(emu, ERROR_INVALID_PARAMETER, 0);
        }
        // hResInfo points to the IMAGE_RESOURCE_DATA_ENTRY.
        read_dword(emu, hResInfo.wrapping_add(4))
    }

    #[apihook("EnumResourceTypes", argc = 3)]
    async fn EnumResourceTypes(co: &mut Coroutine, argv: Vec<u64>, ctx: ApiContext) -> Result<u32> {
        enum_resource_types(co, &argv, &ctx).await
    }

    #[apihook("EnumResourceTypesEx", argc = 5)]
    async fn EnumResourceTypesEx(co: &mut Coroutine, argv: Vec<u64>, ctx: ApiContext) -> Result<u32> {
        enum_resource_types(co, &argv, &ctx).await
    }

    #[apihook("EnumResourceNames", argc = 4)]
    async fn EnumResourceNames(co: &mut Coroutine, argv: Vec<u64>, ctx: ApiContext) -> Result<u32> {
        enum_resource_names(co, &argv, &ctx).await
    }

    #[apihook("EnumResourceNamesEx", argc = 6)]
    async fn EnumResourceNamesEx(co: &mut Coroutine, argv: Vec<u64>, ctx: ApiContext) -> Result<u32> {
        enum_resource_names(co, &argv, &ctx).await
    }

    #[apihook("EnumResourceLanguages", argc = 5)]
    async fn EnumResourceLanguages(co: &mut Coroutine, argv: Vec<u64>, ctx: ApiContext) -> Result<u32> {
        enum_resource_languages(co, &argv, &ctx).await
    }

    #[apihook("EnumResourceLanguagesEx", argc = 7)]
    async fn EnumResourceLanguagesEx(co: &mut Coroutine, argv: Vec<u64>, ctx: ApiContext) -> Result<u32> {
        enum_resource_languages(co, &argv, &ctx).await
    }

    #[apihook("FreeResource", argc = 1)]
    fn FreeResource(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(0)
    }

    #[apihook("GetCurrentDirectory", argc = 2)]
    fn GetCurrentDirectory(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[nBufferLength, lpBuffer] = argv else { unreachable!() };
        let cd = emu.get_cd();
        let required = count_chars(&cd) + 1;
        if nBufferLength < required || lpBuffer == 0 {
            return Ok(required);
        }
        emu.write_mem_string(&cd, lpBuffer, ctx.get_char_width())?;
        Ok(required - 1)
    }

    #[apihook("VirtualAllocExNuma", argc = 6)]
    fn VirtualAllocExNuma(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        Self::VirtualAllocEx(emu, &argv[..5], ctx)
    }

    #[apihook("GetNativeSystemInfo", argc = 1)]
    fn GetNativeSystemInfo(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<()> {
        Self::GetSystemInfo(emu, argv, ctx)
    }

    #[apihook("GetUserDefaultUILanguage", argc = 0)]
    fn GetUserDefaultUILanguage(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(LANG_EN_US)
    }

    #[apihook("SetCurrentDirectory", argc = 1)]
    fn SetCurrentDirectory(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<bool> {
        let &[lpPathName] = argv else { unreachable!() };
        if lpPathName != 0 {
            let path = emu.read_mem_string(lpPathName, ctx.get_char_width(), 0)?;
            ctx.arg("lpPathName").set_display(&path);
            emu.set_cd(&path);
        }
        Ok(true)
    }

    #[apihook("OpenThread", argc = 3)]
    fn OpenThread(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[_dwDesiredAccess, _bInheritHandle, dwThreadId] = argv else { unreachable!() };
        let Some(thread) = emu.get_object_from_id(dwThreadId) else {
            fail!(emu, ERROR_INVALID_PARAMETER, 0);
        };
        Ok(emu.get_object_handle(&thread).unwrap_or(0))
    }

    #[apihook("RaiseException", argc = 4)]
    fn RaiseException(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<HandlerResult> {
        const EXCEPTION_MAXIMUM_PARAMETERS: u64 = 15;
        let &[dwExceptionCode, dwExceptionFlags, nNumberOfArguments, lpArguments] = argv else {
            unreachable!()
        };
        if !emu.config.exceptions.dispatch {
            return Ok(HandlerResult::Return(None));
        }
        let count = if lpArguments != 0 { nNumberOfArguments.min(EXCEPTION_MAXIMUM_PARAMETERS) } else { 0 };
        let ptr_size = emu.get_ptr_size() as u64;
        let mut argv = vec![dwExceptionCode, dwExceptionFlags];
        for i in 0..count {
            argv.push(emu.read_ptr(lpArguments.wrapping_add(i * ptr_size))?);
        }
        Ok(HandlerResult::Call(HandlerFunctionCall {
            function: |mut co, argv, _ctx| {
                Box::pin(async move {
                    seh::raise_exception(&mut co, argv[0] as u32, argv[1] as u32, &argv[2..]).await
                })
            },
            argv,
            ctx: ctx.clone(),
        }))
    }

    /// ConditionMask takes two stack slots on x86. On x64 the fourth slot is unused.
    #[apihook("VerSetConditionMask", argc = 4)]
    fn VerSetConditionMask(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let is_x86 = emu.get_ptr_size() == 4;
        let (mut con_mask, type_mask, condition) =
            if is_x86 { (argv[1] << 32 | argv[0], argv[2], argv[3]) } else { (argv[0], argv[1], argv[2]) };
        let condition = condition & VER_CONDITION_MASK;
        if let Some(bit) = (type_mask as u8).checked_ilog2()
            && condition != 0
        {
            // Only the highest type bit gets the condition
            con_mask |= condition << (3 * bit);
        }
        if is_x86 {
            emu.reg_write(e_arch::X86_REG_EDX, con_mask >> 32);
            con_mask &= u64::from(u32::MAX);
        }
        Ok(con_mask)
    }

    /// dwlConditionMask takes two stack slots on x86. On x64 the fourth slot is unused.
    #[apihook("VerifyVersionInfo", argc = 4)]
    fn VerifyVersionInfo(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<bool> {
        let (vinfo, type_mask) = (argv[0], argv[1]);
        let con_mask = if emu.get_ptr_size() == 4 { argv[3] << 32 | argv[2] } else { argv[2] };
        if type_mask == 0 || con_mask == 0 {
            emu.set_last_error(ERROR_BAD_ARGUMENTS)?;
            return Ok(false);
        }
        let cw = ctx.get_char_width() as u64;
        let mut wanted = [0; 4];
        let fields: [u8; 16] = emu.mem_read_array(vinfo.wrapping_add(4))?;
        for (value, field) in wanted.iter_mut().zip(fields.as_chunks::<4>().0) {
            *value = i64::from(u32::from_le_bytes(*field));
        }
        let [major, minor, build, platform] = wanted;
        let tail: [u8; 7] = emu.mem_read_array(vinfo.wrapping_add(20 + 128 * cw))?;
        let sp_major = i64::from(u16::from_le_bytes([tail[0], tail[1]]));
        let sp_minor = i64::from(u16::from_le_bytes([tail[2], tail[3]]));
        let product = i64::from(tail[6]);
        let ver = &emu.config.system.os_ver;
        let [cur_major, cur_minor, cur_build] =
            [ver.major, ver.minor, ver.build].map(|value| value.unwrap_or(0));
        let cur_sp = i64::from(get_service_pack(cur_build));

        let mut ok = true;
        // The version fields compare as one number: a field that differs decides the result
        let versions = [
            (VER_MAJORVERSION, cur_major, major),
            (VER_MINORVERSION, cur_minor, minor),
            (VER_SERVICEPACKMAJOR, cur_sp, sp_major),
            (VER_SERVICEPACKMINOR, 0, sp_minor),
        ];
        for (bit, current, wanted) in versions {
            if type_mask & bit != 0 {
                ok = check_version(con_mask, bit, current, wanted);
                if !ok || current != wanted {
                    break;
                }
            }
        }
        let others = [
            (VER_BUILDNUMBER, cur_build, build),
            (VER_PLATFORMID, windefs::VER_PLATFORM_WIN32_NT.into(), platform),
            (VER_PRODUCT_TYPE, windefs::VER_NT_WORKSTATION.into(), product),
        ];
        for (bit, current, wanted) in others {
            if ok && type_mask & bit != 0 {
                ok = check_version(con_mask, bit, current, wanted);
            }
        }
        if !ok {
            emu.set_last_error(ERROR_OLD_WIN_VERSION)?;
        }
        Ok(ok)
    }

    #[apihook("FreeConsole", argc = 0)]
    fn FreeConsole(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        Ok(true)
    }

    #[apihook("IsBadWritePtr", argc = 2)]
    fn IsBadWritePtr(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        let &[lp, ucb] = argv else { unreachable!() };
        Ok(!is_range_valid(emu, lp, ucb))
    }

    #[apihook("IsBadStringPtr", argc = 2)]
    fn IsBadStringPtr(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<bool> {
        let &[lpsz, ucchMax] = argv else { unreachable!() };
        let cw = ctx.get_char_width() as u64;
        let mut addr = lpsz;
        let mut remaining = ucchMax;
        while remaining != 0 {
            let count = remaining.min(((PAGE_SIZE - addr % PAGE_SIZE) / cw).max(1));
            let Some(last) = addr.checked_add(count * cw - 1) else { return Ok(true) };
            if !emu.is_address_valid(addr) || !emu.is_address_valid(last) {
                return Ok(true);
            }
            let data = emu.mem_read(addr, (count * cw) as usize)?;
            if data.chunks(cw as usize).any(|unit| unit.iter().all(|byte| *byte == 0)) {
                return Ok(false);
            }
            addr = last.wrapping_add(1);
            remaining -= count;
        }
        Ok(false)
    }

    #[apihook("GetSystemFirmwareTable", argc = 4)]
    fn GetSystemFirmwareTable(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[FirmwareTableProviderSignature, _FirmwareTableID, pFirmwareTableBuffer, BufferSize] = argv
        else {
            unreachable!()
        };
        if FirmwareTableProviderSignature == RSMB_PROVIDER {
            let table = get_raw_smbios_data();
            let size = table.len() as u64;
            if pFirmwareTableBuffer != 0 && BufferSize >= size {
                api::mem_write(emu, pFirmwareTableBuffer, &table)?;
            }
            return Ok(size);
        }
        if ![ACPI_PROVIDER, FIRM_PROVIDER].contains(&FirmwareTableProviderSignature) {
            fail!(emu, ERROR_INVALID_FUNCTION, 0);
        }
        if pFirmwareTableBuffer == 0 {
            return Ok(0x100);
        }
        fill_memory(emu, pFirmwareTableBuffer, 1, BufferSize)?;
        Ok(BufferSize)
    }

    #[apihook("GetTempPath", argc = 2)]
    fn GetTempPath(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[nBufferLength, lpBuffer] = argv else { unreachable!() };
        let mut tempdir =
            emu.get_env().shift_remove("temp").unwrap_or_else(|| "C:\\Windows\\temp".to_owned());
        if !tempdir.ends_with('\\') {
            tempdir.push('\\');
        }
        let new = encode_terminated(&tempdir, ctx.get_char_width())?;
        let length = count_chars(&tempdir);
        if lpBuffer == 0 || nBufferLength <= length {
            return Ok(length + 1);
        }
        ctx.args.at(1).set_display(tempdir);
        api::mem_write(emu, lpBuffer, &new)?;
        Ok(length)
    }

    #[apihook("GetTempPath2", argc = 2)]
    fn GetTempPath2(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        Self::GetTempPath(emu, argv, ctx)
    }

    #[apihook("QueryInformationJobObject", argc = 5)]
    fn QueryInformationJobObject(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[
            _hJob,
            JobObjectInformationClass,
            lpJobObjectInformation,
            cbJobObjectInformationLength,
            lpReturnLength,
        ] = argv
        else {
            unreachable!()
        };
        let x64 = emu.get_ptr_size() == 8;
        let size: u32 = match JobObjectInformationClass {
            JobObjectBasicAccountingInformation => 0x30,
            JobObjectBasicLimitInformation => {
                if x64 {
                    0x40
                } else {
                    0x30
                }
            }
            JobObjectExtendedLimitInformation => {
                if x64 {
                    0x90
                } else {
                    0x70
                }
            }
            _ => fail!(emu, ERROR_INVALID_PARAMETER, 0),
        };
        if lpJobObjectInformation == 0 || cbJobObjectInformationLength < size.into() {
            fail!(emu, ERROR_BAD_LENGTH, 0);
        }
        // The job has no limits and no accounting data
        api::mem_write(emu, lpJobObjectInformation, &vec![0; size as usize])?;
        if lpReturnLength != 0 {
            api::write_dword(emu, lpReturnLength, size)?;
        }
        Ok(1)
    }

    #[apihook("SetPriorityClass", argc = 2)]
    fn SetPriorityClass(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(1)
    }

    #[apihook("SetProcessPriorityBoost", argc = 2)]
    fn SetProcessPriorityBoost(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        fail!(emu, ERROR_SUCCESS, 1)
    }

    #[apihook("GetDriveType", argc = 1)]
    fn GetDriveType(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[lpRootPathName] = argv else { unreachable!() };
        let mut name = if lpRootPathName == 0 {
            // A NULL path means the root of the current directory.
            format!("{}\\", winpath::get_drive(&emu.get_cd()))
        } else {
            let name = emu.read_mem_string(lpRootPathName, ctx.get_char_width(), 0)?;
            if !name.is_empty() {
                ctx.arg("lpRootPathName").set_display(&name);
            }
            name
        };
        if name.starts_with("\\\\?\\") {
            name = name.replace("\\\\?\\", "");
        }
        if name.ends_with(':') {
            name.push('\\');
        }
        Ok(emu.driveman.get_drive_type(&name))
    }

    #[apihook("GetExitCodeProcess", argc = 2)]
    fn GetExitCodeProcess(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[_hProcess, lpExitCode] = argv else { unreachable!() };
        if lpExitCode != 0 {
            api::write_dword(emu, lpExitCode, 0)?;
        }
        Ok(1)
    }

    #[apihook("SetThreadPriority", argc = 2)]
    fn SetThreadPriority(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(1)
    }

    /// Speakeasy does not model the owner or the count of a mutex.
    #[apihook("ReleaseMutex", argc = 1)]
    fn ReleaseMutex(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(1)
    }

    /// See https://en.wikipedia.org/wiki/8.3_filename#VFAT_and_Computer-generated_8.3_filenames
    #[apihook("GetShortPathName", argc = 3)]
    fn GetShortPathName(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[lpszLongPath, lpszShortPath, cchBuffer] = argv else { unreachable!() };
        let cw = ctx.get_char_width();
        let s = emu.read_mem_string(lpszLongPath, cw, 0)?;
        ctx.arg("lpszLongPath").set_display(&s);
        let (first, files) = s.split_once('\\').unwrap_or((&s, ""));
        let mut out = format!("{first}\\");
        if s.contains('\\') {
            let names: Vec<String> = files.split('\\').map(get_short_name).collect();
            out += &names.join("\\");
        }
        let length = count_chars(&out);
        if lpszShortPath == 0 || length + 1 > cchBuffer {
            return Ok(length + 1);
        }
        ctx.arg("lpszShortPath").set_display(&out);
        emu.write_mem_string(&out, lpszShortPath, cw)?;
        Ok(length)
    }

    /// The handler gives the path as it is.
    #[apihook("GetLongPathName", argc = 3)]
    fn GetLongPathName(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[lpszShortPath, lpszLongPath, cchBuffer] = argv else { unreachable!() };
        let cw = ctx.get_char_width();
        let s = emu.read_mem_string(lpszShortPath, cw, 0)?;
        ctx.arg("lpszShortPath").set_display(&s);
        let length = count_chars(&s);
        if lpszLongPath == 0 || cchBuffer <= length {
            return Ok(length + 1);
        }
        emu.write_mem_string(&s, lpszLongPath, cw)?;
        ctx.arg("lpszLongPath").set_display(s);
        Ok(length)
    }

    #[apihook("QueueUserAPC", argc = 3)]
    fn QueueUserAPC(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[pfnAPC, _hThread, dwData] = argv else { unreachable!() };
        emu.create_thread(pfnAPC, dwData, None, Some("apc"), false)?;
        Ok(1)
    }

    #[apihook("DuplicateHandle", argc = 7)]
    fn DuplicateHandle(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[
            hSourceProcessHandle,
            hSourceHandle,
            hTargetProcessHandle,
            lpTargetHandle,
            _dwDesiredAccess,
            _bInheritHandle,
            dwOptions,
        ] = argv
        else {
            unreachable!()
        };
        let source = get_process(emu, hSourceProcessHandle);
        let target = get_process(emu, hTargetProcessHandle);
        let (Some(source), Some(target)) = (source, target) else { fail!(emu, ERROR_INVALID_HANDLE, 0) };
        let hnd = if is_std_handle(emu, hSourceHandle) {
            // A standard handle has no object, so its duplicate is the same value
            hSourceHandle
        } else {
            let Some(obj) = get_process_handle_object(emu, &source, hSourceHandle) else {
                fail!(emu, ERROR_INVALID_HANDLE, 0);
            };
            let hnd = new_process_handle(emu, &target, obj);
            if dwOptions & DUPLICATE_CLOSE_SOURCE != 0 {
                close_process_handle(emu, &source, hSourceHandle);
            }
            hnd
        };
        if lpTargetHandle != 0 {
            api::write_ptr(emu, lpTargetHandle, hnd)?;
        }
        fail!(emu, ERROR_SUCCESS, 1)
    }

    #[apihook("GetBinaryType", argc = 2)]
    fn GetBinaryType(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(0)
    }

    #[apihook("GetThreadUILanguage", argc = 0)]
    fn GetThreadUILanguage(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(LANG_EN_US)
    }

    #[apihook("SetConsoleHistoryInfo", argc = 1)]
    fn SetConsoleHistoryInfo(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(1)
    }

    #[apihook("GetFileInformationByHandle", argc = 2)]
    fn GetFileInformationByHandle(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[hFile, lpFileInformation] = argv else { unreachable!() };
        let Some(file) = api::get_file(emu, hFile) else { fail!(emu, ERROR_INVALID_HANDLE, 0) };
        let (path, is_dir) = (file.borrow().path.clone(), file.borrow().is_dir);
        let mut info = k32defs::BY_HANDLE_FILE_INFORMATION::new(emu.get_ptr_size());
        if is_dir || emu.fileman.is_directory(&path) {
            info.dwFileAttributes = windefs::FILE_ATTRIBUTE_DIRECTORY;
        } else {
            info.dwFileAttributes = windefs::FILE_ATTRIBUTE_ARCHIVE;
            let size = file.borrow_mut().get_size()?;
            info.nFileSizeHigh = (size >> 32) as u32;
            info.nFileSizeLow = size as u32;
        }
        let timestamp = get_system_time(emu)?;
        let ft = get_filetime_struct(emu, timestamp);
        info.ftCreationTime = ft.clone();
        info.ftLastAccessTime = ft.clone();
        info.ftLastWriteTime = ft;
        info.dwVolumeSerialNumber = VOLUME_SERIAL_NUMBER;
        info.nNumberOfLinks = 1;
        let mut crc = flate2::Crc::new();
        crc.update(path.to_lowercase().as_bytes());
        info.nFileIndexLow = crc.sum();
        api::mem_write(emu, lpFileInformation, &info.get_bytes())?;
        fail!(emu, ERROR_SUCCESS, 1)
    }

    #[apihook("GetCommProperties", argc = 2)]
    fn GetCommProperties(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(0)
    }

    #[apihook("GetCommTimeouts", argc = 2)]
    fn GetCommTimeouts(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(0)
    }

    #[apihook("AddAtom", argc = 1)]
    fn AddAtom(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[lpString] = argv else { unreachable!() };
        let s = emu.read_mem_string(lpString, ctx.get_char_width(), 0)?;
        if s.is_empty() {
            fail!(emu, ERROR_INVALID_PARAMETER, 0);
        }
        ctx.arg("lpString").set_display(&s);
        match get_integer_atom(&s) {
            Some(atom) => Ok(atom),
            None => Ok(add_local_atom(emu, &s)),
        }
    }

    #[apihook("FindAtom", argc = 1)]
    fn FindAtom(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[lpString] = argv else { unreachable!() };
        let s = emu.read_mem_string(lpString, ctx.get_char_width(), 0)?;
        if s.is_empty() {
            fail!(emu, ERROR_INVALID_PARAMETER, 0);
        }
        ctx.arg("lpString").set_display(&s);
        if let Some(atom) = get_integer_atom(&s) {
            return Ok(atom);
        }
        let Some(atom) = find_local_atom(emu, &s) else { fail!(emu, ERROR_FILE_NOT_FOUND, 0) };
        Ok(atom)
    }

    #[apihook("GetAtomName", argc = 3)]
    fn GetAtomName(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[nAtom, lpBuffer, nSize] = argv else { unreachable!() };
        let name =
            if nAtom < ATOM_RESERVED { Some(format!("#{nAtom}")) } else { get_local_atom_name(emu, nAtom) };
        let Some(mut s) = name else { fail!(emu, ERROR_FILE_NOT_FOUND, 0) };
        ctx.arg("lpBuffer").set_display(&s);
        if nSize != 0 && count_chars(&s) >= nSize {
            s = take_chars(&s, nSize as usize - 1);
        }
        emu.write_mem_string(&format!("{s}\0"), lpBuffer, ctx.get_char_width())?;
        Ok(count_chars(&s))
    }

    #[apihook("DeleteAtom", argc = 1)]
    fn DeleteAtom(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[nAtom] = argv else { unreachable!() };
        if nAtom < ATOM_RESERVED || delete_local_atom(emu, nAtom) {
            return Ok(0);
        }
        fail!(emu, ERROR_INVALID_HANDLE, nAtom)
    }

    #[apihook("GetProcessHandleCount", argc = 2)]
    fn GetProcessHandleCount(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(0)
    }

    #[apihook("GetMailslotInfo", argc = 5)]
    fn GetMailslotInfo(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(0)
    }

    #[apihook("RtlZeroMemory", argc = 2)]
    fn RtlZeroMemory(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        let &[Destination, Length] = argv else { unreachable!() };
        fill_memory(emu, Destination, 0, Length)
    }

    #[apihook("RtlMoveMemory", argc = 3)]
    fn RtlMoveMemory(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        let &[Destination, Source, Length] = argv else { unreachable!() };
        let buf = emu.mem_read(Source, Length as usize)?;
        api::mem_write(emu, Destination, &buf)
    }

    #[apihook("QueryPerformanceFrequency", argc = 1)]
    fn QueryPerformanceFrequency(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[lpFrequency] = argv else { unreachable!() };
        api::write_qword(emu, lpFrequency, windefs::PERF_FREQUENCY.into())?;
        Ok(1)
    }

    #[apihook("FindFirstVolume", argc = 2)]
    fn FindFirstVolume(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[lpszVolumeName, _cchBufferLength] = argv else { unreachable!() };
        // Each drive contains a single volume
        let drives = emu.driveman.walk_drives().iter();
        let volumes: Vec<String> = drives
            .filter_map(|drive| drive.volume_guid_path.clone())
            .filter(|path| !path.is_empty())
            .collect();
        let mut volumes = volumes.into_iter();
        let Some(path) = volumes.next() else { fail!(emu, ERROR_NO_MORE_FILES, get_max_int(emu)) };
        let hnd = state(emu).find_volumes.new_handle(VolumeFind { volumes: Shared::new(volumes) });
        ctx.arg("lpszVolumeName").set_display(&path);
        emu.write_mem_string(&path, lpszVolumeName, ctx.get_char_width())?;
        Ok(hnd)
    }

    #[apihook("FindNextVolume", argc = 3)]
    fn FindNextVolume(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[hFindVolume, lpszVolumeName, _cchBufferLength] = argv else { unreachable!() };
        let search = state(emu).find_volumes.get(hFindVolume);
        let Some(search) = search.filter(|_| hFindVolume != 0) else { fail!(emu, ERROR_INVALID_HANDLE, 0) };
        let next = search.volumes.borrow_mut().next();
        let Some(path) = next else { fail!(emu, ERROR_NO_MORE_FILES, 0) };
        ctx.arg("lpszVolumeName").set_display(&path);
        emu.write_mem_string(&path, lpszVolumeName, ctx.get_char_width())?;
        Ok(1)
    }

    #[apihook("FindVolumeClose", argc = 1)]
    fn FindVolumeClose(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[hFindVolume] = argv else { unreachable!() };
        if state(emu).find_volumes.close(hFindVolume).is_none() {
            fail!(emu, ERROR_INVALID_HANDLE, 0);
        }
        Ok(1)
    }

    /// The handler does not connect the port to the file, and it ignores a port that exists.
    #[apihook("CreateIoCompletionPort", argc = 4)]
    fn CreateIoCompletionPort(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Ok(emu.new_handle(Shared::new(IoCompletionPort::default())))
    }

    #[apihook("GetVolumePathNamesForVolumeName", argc = 4)]
    fn GetVolumePathNamesForVolumeName(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        ctx: &ApiContext,
    ) -> Result<u32> {
        let &[lpszVolumeName, lpszVolumePathNames, cchBufferLength, lpcchReturnLength] = argv else {
            unreachable!()
        };
        let cw = ctx.get_char_width();
        let volume_guid_path = emu.read_mem_string(lpszVolumeName, cw, 0)?;
        if !volume_guid_path.is_empty() {
            ctx.arg("lpszVolumeName").set_display(&volume_guid_path);
        }
        let Some(drive) = emu.driveman.get_drive("", &volume_guid_path) else { return Ok(1) };
        let Some(root_path) = drive.root_path.clone() else {
            bail!(Value, "unsupported operand type(s) for +: 'NoneType' and 'str'");
        };
        // An additional NUL ends the list.
        let names = format!("{root_path}\0\0");
        let length = count_chars(&names);
        let fits = lpszVolumePathNames != 0 && cchBufferLength >= length;
        if fits {
            emu.write_mem_string(&names, lpszVolumePathNames, cw)?;
            ctx.arg("lpszVolumePathNames").set_display(root_path);
        } else {
            emu.set_last_error(windefs::ERROR_MORE_DATA)?;
        }
        if lpcchReturnLength != 0 {
            api::write_dword(emu, lpcchReturnLength, length as u32)?;
        }
        Ok(fits.into())
    }

    #[apihook("GetLogicalDrives", argc = 0)]
    fn GetLogicalDrives(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let letters = &emu.driveman.drive_letters;
        Ok(('A'..='Z').enumerate().filter(|(_, letter)| letters.contains(letter)).map(|(i, _)| 1 << i).sum())
    }

    #[apihook("GetLogicalDriveStrings", argc = 2)]
    fn GetLogicalDriveStrings(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[nBufferLength, lpBuffer] = argv else { unreachable!() };
        let letters = &emu.driveman.drive_letters;
        let roots: String = ('A'..='Z')
            .filter(|letter| letters.contains(letter))
            .map(|letter| format!("{letter}:\\\0"))
            .collect();
        let length = roots.len() as u64;
        if nBufferLength <= length || lpBuffer == 0 {
            return Ok(length + 1);
        }
        emu.write_mem_string(&format!("{roots}\0"), lpBuffer, ctx.get_char_width())?;
        Ok(length)
    }

    #[apihook("GlobalMemoryStatus", argc = 1)]
    fn GlobalMemoryStatus(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        let &[lpBuffer] = argv else { unreachable!() };
        let ptr_size = emu.get_ptr_size();
        let total_virtual = if ptr_size == 4 { 0x7FFE0000 } else { 0x7FFFFFFE0000 };
        let sizes = [8 * GB, 5 * GB, 8 * GB, 4 * GB, total_virtual, total_virtual - 0x10000000];
        let mut limits = [get_max_int(emu); 6];
        if ptr_size == 4 && !is_large_address_aware(emu)? {
            // Windows reports at most 2 GB of memory and address space to these images
            for i in [0, 1, 4, 5] {
                limits[i] = 0x7FFFFFFF;
            }
        }
        let mut buf = Vec::new();
        buf.extend((8 + sizes.len() as u32 * ptr_size as u32).to_le_bytes());
        buf.extend(80_u32.to_le_bytes());
        for (size, limit) in sizes.into_iter().zip(limits) {
            buf.extend(&size.min(limit).to_le_bytes()[..ptr_size]);
        }
        emu.mem_write(lpBuffer, &buf)
    }

    #[apihook("GlobalMemoryStatusEx", argc = 1)]
    fn GlobalMemoryStatusEx(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        const MEMORYSTATUSEX_SIZE: u32 = 64;
        let &[lpBuffer] = argv else { unreachable!() };
        if read_dword(emu, lpBuffer)? != MEMORYSTATUSEX_SIZE {
            fail!(emu, ERROR_INVALID_PARAMETER, 0);
        }
        let mut buf = Vec::new();
        buf.extend(MEMORYSTATUSEX_SIZE.to_le_bytes());
        // dwMemoryLoad
        buf.extend(80_u32.to_le_bytes());
        // The total and available size of the physical memory, the page file, the virtual memory, and the available
        // extended virtual memory
        for size in [8 * GB, 5 * GB, 8 * GB, 4 * GB, 8 * GB, 7 * GB, 0] {
            buf.extend(size.to_le_bytes());
        }
        emu.mem_write(lpBuffer, &buf)?;
        Ok(1)
    }

    #[apihook("GetDiskFreeSpaceEx", argc = 4)]
    fn GetDiskFreeSpaceEx(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        let &[_lpDirectoryName, lpFreeBytesAvailableToCaller, lpTotalNumberOfBytes, lpTotalNumberOfFreeBytes] =
            argv
        else {
            unreachable!()
        };
        let sizes = [
            (lpFreeBytesAvailableToCaller, 40 * GB),
            (lpTotalNumberOfBytes, 100 * GB),
            (lpTotalNumberOfFreeBytes, 40 * GB),
        ];
        for (ptr, size) in sizes {
            if ptr != 0 {
                api::write_qword(emu, ptr, size)?;
            }
        }
        Ok(true)
    }

    #[apihook("GetSystemDefaultLangID", argc = 0)]
    fn GetSystemDefaultLangID(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(LANG_EN_US)
    }

    #[apihook("ResetEvent", argc = 1)]
    fn ResetEvent(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        let &[hEvent] = argv else { unreachable!() };
        signal_event(emu, hEvent, false)
    }

    #[apihook("WaitForMultipleObjects", argc = 4)]
    fn WaitForMultipleObjects(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[nCount, lpHandles, bWaitAll, dwMilliseconds] = argv else { unreachable!() };
        let ptr_size = emu.get_ptr_size() as u64;
        // `None` is an object that is not an event.
        let mut events = Vec::new();
        for i in 0..if lpHandles != 0 { nCount } else { 0 } {
            let hnd = emu.read_ptr(lpHandles.wrapping_add(i * ptr_size))?;
            if is_std_handle(emu, hnd) {
                events.push(None);
                continue;
            }
            let Some(obj) = emu.get_object_from_handle(hnd) else {
                fail!(emu, ERROR_INVALID_HANDLE, windefs::WAIT_FAILED);
            };
            events.push(if let Object::Event(event) = obj { Some(event) } else { None });
        }
        let events: Option<Vec<_>> = events.into_iter().collect();
        match events.filter(|events| !events.is_empty()) {
            Some(events) => wait_for_events(emu, &events, bWaitAll != 0, dwMilliseconds),
            None => Ok(windefs::WAIT_OBJECT_0),
        }
    }

    #[apihook("GetComputerNameEx", argc = 3)]
    fn GetComputerNameEx(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[NameType, lpBuffer, nSize] = argv else { unreachable!() };
        ctx.arg("NameType").set_display(decode(&COMPUTER_NAME_FORMAT::TABLE, NameType));
        let hostname = emu.config.system.hostname.clone();
        let length = count_chars(&hostname) as u32;
        let size = read_dword(emu, nSize)?;
        if lpBuffer == 0 || size <= length {
            api::write_dword(emu, nSize, length + 1)?;
            fail!(emu, ERROR_MORE_DATA, 0);
        }
        emu.write_mem_string(&hostname, lpBuffer, ctx.get_char_width())?;
        api::write_dword(emu, nSize, length)?;
        ctx.arg("lpBuffer").set_display(hostname);
        Ok(1)
    }

    #[apihook("GetDateFormat", argc = 6)]
    fn GetDateFormat(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[Locale, _dwFlags, lpDate, lpFormat, lpDateStr, cchDate] = argv else { unreachable!() };
        ctx.arg("Locale").set_display(decode(&LCID::TABLE, Locale));
        let format = read_time_format(emu, ctx, lpFormat, "MM/dd/yyyy")?;
        let date = if lpDate != 0 {
            let mut st = k32defs::SYSTEMTIME::new(emu.get_ptr_size());
            emu.mem_cast(&mut st, lpDate).ok().and_then(|()| get_date(&st))
        } else {
            Some(get_local_time(emu)?.date_naive())
        };
        let Some(date) = date else { fail!(emu, ERROR_INVALID_PARAMETER, 0) };
        let text = render_time_pictures(&format, |letter, count| render_date_picture(date, letter, count));
        write_time_text(emu, ctx, "lpDateStr", &text, lpDateStr, cchDate)
    }

    #[apihook("DeviceIoControl", argc = 8)]
    fn DeviceIoControl(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[
            hDevice,
            dwIoControlCode,
            lpInBuffer,
            nInBufferSize,
            lpOutBuffer,
            nOutBufferSize,
            lpBytesReturned,
            _lpOverlapped,
        ] = argv
        else {
            unreachable!()
        };
        if lpBytesReturned != 0 {
            api::write_dword(emu, lpBytesReturned, 0)?;
        }
        let Some(obj) = emu.get_object_from_handle(hDevice) else { fail!(emu, ERROR_INVALID_HANDLE, 0) };
        let mut in_buf = Vec::new();
        if lpInBuffer != 0 {
            in_buf = emu.mem_read(lpInBuffer, nInBufferSize as usize)?;
        }
        let (mut nts, outbuf) = match &obj {
            Object::Device(device) => emu.dev_ioctl(device, dwIoControlCode as u32, &in_buf),
            _ => (ddk::STATUS_INVALID_DEVICE_REQUEST, Vec::new()),
        };
        let mut out_written = 0;
        if lpOutBuffer != 0 {
            if nOutBufferSize < outbuf.len() as u64 {
                nts = ddk::STATUS_BUFFER_TOO_SMALL;
            } else {
                api::mem_write(emu, lpOutBuffer, &outbuf)?;
                out_written = outbuf.len() as u32;
            }
        }
        if lpBytesReturned != 0 {
            api::write_dword(emu, lpBytesReturned, out_written)?;
        }
        match nts {
            ddk::STATUS_SUCCESS => fail!(emu, ERROR_SUCCESS, 1),
            ddk::STATUS_BUFFER_TOO_SMALL => fail!(emu, ERROR_INSUFFICIENT_BUFFER, 0),
            _ => fail!(emu, ERROR_INVALID_PARAMETER, 0),
        }
    }

    #[apihook("GetTimeFormat", argc = 6)]
    fn GetTimeFormat(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[Locale, _dwFlags, lpTime, lpFormat, lpTimeStr, cchTime] = argv else { unreachable!() };
        ctx.arg("Locale").set_display(decode(&LCID::TABLE, Locale));
        let format = read_time_format(emu, ctx, lpFormat, "hh:mm:ss")?;
        let time = if lpTime != 0 {
            let mut st = k32defs::SYSTEMTIME::new(emu.get_ptr_size());
            emu.mem_cast(&mut st, lpTime)
                .ok()
                .and_then(|()| NaiveTime::from_hms_opt(st.wHour.into(), st.wMinute.into(), st.wSecond.into()))
        } else {
            Some(get_local_time(emu)?.time())
        };
        let Some(time) = time else { fail!(emu, ERROR_INVALID_PARAMETER, 0) };
        let text = render_time_pictures(&format, |letter, count| render_time_picture(time, letter, count));
        write_time_text(emu, ctx, "lpTimeStr", &text, lpTimeStr, cchTime)
    }

    #[apihook("FlushFileBuffers", argc = 1)]
    fn FlushFileBuffers(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        fail!(emu, ERROR_SUCCESS, 1)
    }

    #[apihook("GetExitCodeThread", argc = 2)]
    fn GetExitCodeThread(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        let &[hThread, lpExitCode] = argv else { unreachable!() };
        let Some(thread) = get_thread(emu, hThread) else { fail!(emu, ERROR_INVALID_HANDLE, false) };
        if lpExitCode != 0 {
            // Threads run one after another, so a thread that has not run yet has ended when another run asks, as for a
            // wait on it.
            let is_current = emu.get_current_thread().as_ref() == Some(&thread);
            let exit_code = if is_current {
                windefs::STILL_ACTIVE
            } else {
                thread.borrow().exit_code.unwrap_or(0) as u32
            };
            api::write_dword(emu, lpExitCode, exit_code)?;
        }
        Ok(true)
    }

    #[apihook("InitializeConditionVariable", argc = 1)]
    fn InitializeConditionVariable(
        _emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        Ok(0)
    }

    #[apihook("WakeAllConditionVariable", argc = 1)]
    fn WakeAllConditionVariable(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    /// Threads run one after another, so no other thread can change the value or wake this thread during the wait. A
    /// finite wait times out at once. An INFINITE wait ends the run of the thread, so that the queued runs can execute.
    #[apihook("WaitOnAddress", argc = 4)]
    fn WaitOnAddress(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        let &[Address, CompareAddress, AddressSize, dwMilliseconds] = argv else { unreachable!() };
        if ![1, 2, 4, 8].contains(&AddressSize) {
            fail!(emu, ERROR_INVALID_PARAMETER, false);
        }
        let size = AddressSize as usize;
        if emu.mem_read(Address, size)? != emu.mem_read(CompareAddress, size)? {
            return Ok(true);
        }
        if dwMilliseconds == u64::from(u32::MAX) {
            emu.exit_process()?;
            return Ok(true);
        }
        advance_clock(emu, dwMilliseconds)?;
        fail!(emu, ERROR_TIMEOUT, false)
    }

    #[apihook("WakeByAddressSingle", argc = 1)]
    fn WakeByAddressSingle(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    #[apihook("WakeByAddressAll", argc = 1)]
    fn WakeByAddressAll(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    #[apihook("Wow64DisableWow64FsRedirection", argc = 1)]
    fn Wow64DisableWow64FsRedirection(
        _emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        Ok(1)
    }

    #[apihook("Wow64RevertWow64FsRedirection", argc = 1)]
    fn Wow64RevertWow64FsRedirection(
        _emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        Ok(1)
    }

    #[apihook("EnumProcesses", argc = 3)]
    fn EnumProcesses(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[lpidProcess, cb, lpcbNeeded] = argv else { unreachable!() };
        let pids: Vec<u32> = emu.get_processes().iter().map(|proc| proc.borrow().pid()).collect();
        let count = (pids.len() as u64).min(cb / 4);
        for (i, pid) in (0..count).zip(pids) {
            api::write_dword(emu, lpidProcess.wrapping_add(i * 4), pid)?;
        }
        if lpcbNeeded != 0 {
            api::write_dword(emu, lpcbNeeded, count as u32 * 4)?;
        }
        Ok(1)
    }

    #[apihook("GetModuleFileNameExA", argc = 4)]
    fn GetModuleFileNameExA(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[hProcess, hModule, lpFilename, nSize] = argv else { unreachable!() };
        if hModule != 0 {
            return Self::GetModuleFileName(emu, &argv[1..], ctx);
        }
        let cw = ctx.get_char_width();
        let Some(proc) = get_process(emu, hProcess) else { fail!(emu, ERROR_INVALID_HANDLE, 0) };
        let filename = proc.borrow().path.clone();
        if filename.is_empty() {
            return Ok(0);
        }
        let mut out = api::encode_string(&filename, cw)?;
        let size = (out.len() / cw) as u64;
        if nSize < size + cw as u64 {
            emu.set_last_error(windefs::ERROR_INSUFFICIENT_BUFFER)?;
            // A size smaller than the terminator counts from the end of the name.
            let end = match (nSize as usize).checked_sub(cw) {
                Some(end) => end,
                None => (out.len() + nSize as usize).saturating_sub(cw),
            };
            out.truncate(end);
        }
        out.extend(std::iter::repeat_n(0, cw));
        api::mem_write(emu, lpFilename, &out)?;
        Ok(size)
    }

    #[apihook("GetThreadPriority", argc = 1)]
    fn GetThreadPriority(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(k32defs::THREAD_PRIORITY_NORMAL)
    }

    #[apihook("UnhandledExceptionFilter", argc = 1)]
    fn UnhandledExceptionFilter(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<i32> {
        Ok(windefs::EXCEPTION_EXECUTE_HANDLER)
    }

    #[apihook("GetSystemTimePreciseAsFileTime", argc = 1)]
    fn GetSystemTimePreciseAsFileTime(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<()> {
        let &[lpSystemTimeAsFileTime] = argv else { unreachable!() };
        let timestamp = get_system_time(emu)?;
        api::write_qword(emu, lpSystemTimeAsFileTime, timestamp)
    }

    #[apihook("AddVectoredExceptionHandler", argc = 2)]
    fn AddVectoredExceptionHandler(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u64> {
        let &[First, Handler] = argv else { unreachable!() };
        emu.add_vectored_exception_handler(First != 0, Handler);
        Ok(Handler)
    }

    #[apihook("AddVectoredContinueHandler", argc = 2)]
    fn AddVectoredContinueHandler(
        _emu: &mut WindowsEmulator,
        argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u64> {
        let &[_First, Handler] = argv else { unreachable!() };
        Ok(Handler)
    }

    #[apihook("RemoveVectoredExceptionHandler", argc = 1)]
    fn RemoveVectoredExceptionHandler(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        let &[Handle] = argv else { unreachable!() };
        if !emu.get_veh_handlers().contains(&Handle) {
            return Ok(0);
        }
        emu.remove_vectored_exception_handler(Handle);
        Ok(1)
    }

    #[apihook("GetSystemDefaultUILanguage", argc = 0)]
    fn GetSystemDefaultUILanguage(
        _emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        Ok(LANG_EN_US)
    }

    #[apihook("GetUserDefaultLangID", argc = 0)]
    fn GetUserDefaultLangID(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(LANG_EN_US)
    }

    #[apihook("GetUserDefaultLCID", argc = 0)]
    fn GetUserDefaultLCID(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(LANG_EN_US)
    }

    /// The only locale is en-US. lpLocaleEnumProc gets its LCID as 8 hex digits. It has no alternate sort, so
    /// LCID_ALTERNATE_SORTS alone gives no locale.
    #[apihook("EnumSystemLocales", argc = 2)]
    async fn EnumSystemLocales(co: &mut Coroutine, argv: Vec<u64>, ctx: ApiContext) -> Result<u32> {
        let (lpLocaleEnumProc, dwFlags) = (argv[0], argv[1]);
        let supported = u64::from(k32defs::LCID_INSTALLED | k32defs::LCID_SUPPORTED);
        // Wine handles 0 as LCID_SUPPORTED.
        let names: &[&str] = if dwFlags == 0 || dwFlags & supported != 0 { &["00000409"] } else { &[] };
        enum_locales(co, ctx.get_char_width(), lpLocaleEnumProc, names, &[]).await
    }

    /// The only locale is en-US, a specific locale with the default sort.
    #[apihook("EnumSystemLocalesEx", argc = 4)]
    async fn EnumSystemLocalesEx(co: &mut Coroutine, argv: Vec<u64>, _ctx: ApiContext) -> Result<u32> {
        let (lpLocaleEnumProcEx, dwFlags, lParam, lpReserved) = (argv[0], argv[1], argv[2], argv[3]);
        if lpReserved != 0 {
            co.emu().set_last_error(windefs::ERROR_INVALID_PARAMETER)?;
            return Ok(0);
        }
        let flags = u64::from(k32defs::LOCALE_WINDOWS | k32defs::LOCALE_SPECIFICDATA);
        let names: &[&str] = if dwFlags == 0 || dwFlags & flags != 0 { &["en-US"] } else { &[] };
        enum_locales(co, 2, lpLocaleEnumProcEx, names, &[flags, lParam]).await
    }

    #[apihook("GetSystemDefaultLCID", argc = 0)]
    fn GetSystemDefaultLCID(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(LANG_EN_US)
    }

    #[apihook("GetTempFileName", argc = 4)]
    fn GetTempFileName(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[lpPathName, lpPrefixString, uUnique, lpTempFileName] = argv else { unreachable!() };
        let cw = ctx.get_char_width();
        let path = emu.read_mem_string(lpPathName, cw, 0)?;
        let prefix =
            if lpPrefixString != 0 { emu.read_mem_string(lpPrefixString, cw, 0)? } else { String::new() };
        let mut unique = uUnique & 0xFFFF;
        let create = unique == 0;
        if create {
            unique = (get_tick_count(emu)? & 0xFFFF).max(1);
        }
        let out = format!("{}\\{}{unique:X}.TMP", path.trim_end_matches('\\'), take_chars(&prefix, 3));
        ctx.arg("lpTempFileName").set_display(&out);
        emu.write_mem_string(&out, lpTempFileName, cw)?;
        if create {
            emu.file_open(&out, OpenOptions { create: true, ..Default::default() })?;
        }
        Ok(unique)
    }

    #[apihook("_llseek", argc = 3)]
    fn _llseek(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[hFile, lOffset, iOrigin] = argv else { unreachable!() };
        let Some(file) = api::get_file(emu, hFile) else {
            fail!(emu, ERROR_INVALID_HANDLE, windefs::HFILE_ERROR);
        };
        let Some(position) = move_file_pointer(emu, &file, (lOffset as i32).into(), iOrigin)? else {
            return Ok(windefs::HFILE_ERROR);
        };
        fail!(emu, ERROR_SUCCESS, position as u32)
    }

    #[apihook("_lopen", argc = 2)]
    fn _lopen(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[lpPathName, _iReadWrite] = argv else { unreachable!() };
        let filename = emu.read_mem_string(lpPathName, 1, 0)?;
        let hnd = emu.file_open(&filename, OpenOptions::default())?;
        Ok(hnd.filter(|hnd| *hnd != 0).unwrap_or(windefs::HFILE_ERROR.into()))
    }

    #[apihook("_lclose", argc = 1)]
    fn _lclose(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[hFile] = argv else { unreachable!() };
        if !emu.close_handle(hFile) {
            fail!(emu, ERROR_INVALID_HANDLE, windefs::HFILE_ERROR);
        }
        Ok(0)
    }

    #[apihook("GetConsoleTitle", argc = 2)]
    fn GetConsoleTitle(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        const TITLE: &str = "explorer.exe";
        let &[lpConsoleTitle, nSize] = argv else { unreachable!() };
        if lpConsoleTitle != 0 && nSize != 0 {
            let out = &TITLE[..TITLE.len().min(nSize as usize - 1)];
            emu.write_mem_string(out, lpConsoleTitle, ctx.get_char_width())?;
            ctx.arg("lpConsoleTitle").set_display(out);
        }
        Ok(TITLE.len() as u64)
    }

    #[apihook("InitializeSRWLock", argc = 1)]
    fn InitializeSRWLock(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    #[apihook("AcquireSRWLockShared", argc = 1)]
    fn AcquireSRWLockShared(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    #[apihook("ReleaseSRWLockShared", argc = 1)]
    fn ReleaseSRWLockShared(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    #[apihook("AcquireSRWLockExclusive", argc = 1)]
    fn AcquireSRWLockExclusive(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    #[apihook("ReleaseSRWLockExclusive", argc = 1)]
    fn ReleaseSRWLockExclusive(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    #[apihook("GetPhysicallyInstalledSystemMemory", argc = 1)]
    fn GetPhysicallyInstalledSystemMemory(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        let &[TotalMemoryInKilobytes] = argv else { unreachable!() };
        api::write_qword(emu, TotalMemoryInKilobytes, 0x200000)?;
        Ok(1)
    }

    #[apihook("CreateWaitableTimerExW", argc = 4)]
    fn CreateWaitableTimerExW(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[_lpTimerAttributes, lpTimerName, dwFlags, _dwDesiredAccess] = argv else { unreachable!() };
        let manual_reset = dwFlags & CREATE_WAITABLE_TIMER_MANUAL_RESET != 0;
        create_waitable_timer(emu, ctx, lpTimerName, manual_reset, 2)
    }

    #[apihook("GetProcessAffinityMask", argc = 3)]
    fn GetProcessAffinityMask(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[_hProcess, lpProcessAffinityMask, lpSystemAffinityMask] = argv else { unreachable!() };
        for ptr in [lpProcessAffinityMask, lpSystemAffinityMask] {
            if ptr != 0 {
                api::write_ptr(emu, ptr, (1 << PROCESSOR_COUNT) - 1)?;
            }
        }
        Ok(1)
    }

    #[apihook("GetActiveProcessorGroupCount", argc = 0)]
    fn GetActiveProcessorGroupCount(
        _emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        Ok(1)
    }

    #[apihook("GetMaximumProcessorGroupCount", argc = 0)]
    fn GetMaximumProcessorGroupCount(
        _emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        Ok(1)
    }

    #[apihook("GetActiveProcessorCount", argc = 1)]
    fn GetActiveProcessorCount(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[GroupNumber] = argv else { unreachable!() };
        if [0, ALL_PROCESSOR_GROUPS].contains(&(GroupNumber & 0xFFFF)) {
            return Ok(PROCESSOR_COUNT);
        }
        fail!(emu, ERROR_INVALID_PARAMETER, 0)
    }

    #[apihook("GetMaximumProcessorCount", argc = 1)]
    fn GetMaximumProcessorCount(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        Self::GetActiveProcessorCount(emu, argv, ctx)
    }

    #[apihook("SetConsoleCtrlHandler", argc = 2)]
    fn SetConsoleCtrlHandler(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(1)
    }

    #[apihook("WTSGetActiveConsoleSessionId", argc = 0)]
    fn WTSGetActiveConsoleSessionId(
        emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        Ok(current_process(emu)?.borrow().session)
    }

    #[apihook("WaitForSingleObjectEx", argc = 3)]
    fn WaitForSingleObjectEx(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(windefs::WAIT_OBJECT_0)
    }

    #[apihook("GetProfileInt", argc = 3)]
    fn GetProfileInt(_emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[_lpAppName, _lpKeyName, nDefault] = argv else { unreachable!() };
        Ok(nDefault)
    }

    #[apihook("CreateSemaphore", argc = 4)]
    fn CreateSemaphore(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[_lpSemaphoreAttributes, lInitialCount, lMaximumCount, lpName] = argv else { unreachable!() };
        let (initial, maximum) = (lInitialCount as i32, lMaximumCount as i32);
        if maximum <= 0 || !(0..=maximum).contains(&initial) {
            fail!(emu, ERROR_INVALID_PARAMETER, 0);
        }
        let (name, obj) = read_object_name(emu, ctx, "lpName", lpName, ctx.get_char_width())?;
        if let Some(obj) = obj {
            emu.set_last_error(windefs::ERROR_ALREADY_EXISTS)?;
            return Ok(emu.get_object_handle(&obj).unwrap_or(0));
        }
        emu.set_last_error(windefs::ERROR_SUCCESS)?;
        Ok(emu.create_semaphore(&name)?.0)
    }

    #[apihook("OpenSemaphore", argc = 3)]
    fn OpenSemaphore(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[_dwDesiredAccess, _bInheritHandle, lpName] = argv else { unreachable!() };
        let hnd = open_named_object(emu, ctx, lpName)?;
        if hnd != 0 {
            emu.set_last_error(windefs::ERROR_SUCCESS)?;
        }
        Ok(hnd)
    }

    #[apihook("SetThreadStackGuarantee", argc = 1)]
    fn SetThreadStackGuarantee(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(1)
    }

    #[apihook("SetThreadDescription", argc = 2)]
    fn SetThreadDescription(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(windefs::ERROR_SUCCESS)
    }

    #[apihook("InitOnceBeginInitialize", argc = 4)]
    fn InitOnceBeginInitialize(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[lpInitOnce, dwFlags, fPending, lpContext] = argv else { unreachable!() };
        let state = emu.read_ptr(lpInitOnce)?;
        let is_async = dwFlags & u64::from(k32defs::INIT_ONCE_ASYNC) != 0;
        let mut pending = 0;
        if state & 3 == 2 {
            if lpContext != 0 {
                api::write_ptr(emu, lpContext, state & !3)?;
            }
        } else if dwFlags & u64::from(k32defs::INIT_ONCE_CHECK_ONLY) != 0 {
            fail!(emu, ERROR_GEN_FAILURE, 0);
        } else if (state & 3 == 1 && is_async) || (state & 3 == 3 && !is_async) {
            fail!(emu, ERROR_INVALID_PARAMETER, 0);
        } else {
            api::write_ptr(emu, lpInitOnce, if is_async { 3 } else { 1 })?;
            pending = 1;
        }
        if fPending != 0 {
            api::write_dword(emu, fPending, pending)?;
        }
        Ok(1)
    }

    #[apihook("InitOnceComplete", argc = 3)]
    fn InitOnceComplete(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[lpInitOnce, dwFlags, lpContext] = argv else { unreachable!() };
        let state = emu.read_ptr(lpInitOnce)?;
        if lpContext & 3 != 0 {
            fail!(emu, ERROR_INVALID_PARAMETER, 0);
        }
        if state & 1 == 0 {
            fail!(emu, ERROR_GEN_FAILURE, 0);
        }
        let has_failed = dwFlags & u64::from(k32defs::INIT_ONCE_INIT_FAILED) != 0;
        api::write_ptr(emu, lpInitOnce, if has_failed { 0 } else { lpContext | 2 })?;
        Ok(1)
    }

    /// The result of InitFn is not read back, so the initialization always succeeds.
    #[apihook("InitOnceExecuteOnce", argc = 4)]
    fn InitOnceExecuteOnce(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[InitOnce, InitFn, Parameter, Context] = argv else { unreachable!() };
        if emu.read_ptr(InitOnce)? & 3 == 2 {
            return Ok(1);
        }
        api::write_ptr(emu, InitOnce, 2)?;
        api::setup_callback(emu, InitFn, &[InitOnce, Parameter, Context])?;
        Ok(1)
    }

    #[apihook("FlsGetValue2", argc = 1)]
    fn FlsGetValue2(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[dwTlsIndex] = argv else { unreachable!() };
        let thread = current_thread(emu)?;
        let value =
            usize::try_from(dwTlsIndex).ok().and_then(|index| thread.borrow().fls.get(index).copied());
        Ok(value.unwrap_or(0))
    }

    #[apihook("MulDiv", argc = 3)]
    fn MulDiv(_emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[nNumber, nNumerator, nDenominator] = argv else { unreachable!() };
        if nDenominator == 0 {
            return Ok(0);
        }
        Ok(divide_as_double(u128::from(nNumber) * u128::from(nNumerator), nDenominator))
    }

    #[apihook("GlobalAddAtomA", argc = 1)]
    fn GlobalAddAtomA(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        // Return a fake ATOM value. ATOMs are 16-bit identifiers.
        Ok(0x1234)
    }
}

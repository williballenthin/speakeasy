//! x64 table-based unwinding: RtlLookupFunctionEntry and RtlVirtualUnwind.
//!
//! The functions read guest memory through a `read(address, size)` callback and unwind a CONTEXT64 in place. The
//! exception dispatcher and the API handlers of the same name both use them.
//!
//! See <https://learn.microsoft.com/en-us/cpp/build/exception-handling-x64>.
use crate::{
    bail,
    errors::{EmuError, Result},
    winenv::defs::windows::windows::{CONTEXT64, M128A},
};

/// Read guest memory: `read(address, size)`.
pub type Reader<'a> = dyn FnMut(u64, usize) -> Result<Vec<u8>> + 'a;

pub const UNW_FLAG_EHANDLER: u32 = 1;
pub const UNW_FLAG_UHANDLER: u32 = 2;
pub const UNW_FLAG_CHAININFO: u32 = 4;

pub const UWOP_PUSH_NONVOL: u8 = 0;
pub const UWOP_ALLOC_LARGE: u8 = 1;
pub const UWOP_ALLOC_SMALL: u8 = 2;
pub const UWOP_SET_FPREG: u8 = 3;
pub const UWOP_SAVE_NONVOL: u8 = 4;
pub const UWOP_SAVE_NONVOL_FAR: u8 = 5;
pub const UWOP_SAVE_XMM128: u8 = 8;
pub const UWOP_SAVE_XMM128_FAR: u8 = 9;
pub const UWOP_PUSH_MACHFRAME: u8 = 10;

const IMAGE_DIRECTORY_ENTRY_EXCEPTION: u64 = 3;
const RUNTIME_FUNCTION_SIZE: usize = 12;

/// The maximum length of a chain of unwind infos, because corrupt data can loop.
pub const MAX_CHAIN: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RuntimeFunction {
    pub image_base: u64,
    /// The address of the RUNTIME_FUNCTION entry.
    pub address: u64,
    /// The RVAs of the start and the end of the function.
    pub begin: u32,
    pub end: u32,
    /// The RVA of the UNWIND_INFO.
    pub unwind_info: u32,
}

/// What RtlVirtualUnwind reports about the frame that it unwound.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FrameInfo {
    pub establisher_frame: u64,
    /// The address of the language handler, or 0.
    pub handler: u64,
    /// The address of the data of the handler, for example the C scope table, or 0.
    pub handler_data: u64,
}

fn read_bytes<const N: usize>(read: &mut Reader, address: u64) -> Result<[u8; N]> {
    let data = read(address, N)?;
    data.try_into().map_err(|_| EmuError::Value(format!("unpack requires a buffer of {N} bytes")))
}

fn read_u32(read: &mut Reader, address: u64) -> Result<u32> {
    Ok(u32::from_le_bytes(read_bytes(read, address)?))
}

fn read_u64(read: &mut Reader, address: u64) -> Result<u64> {
    Ok(u64::from_le_bytes(read_bytes(read, address)?))
}

fn get_u32(data: &[u8], index: usize) -> u32 {
    data[index * 4..index * 4 + 4].iter().rev().fold(0, |value, byte| (value << 8) | u32::from(*byte))
}

/// Get the (begin, end, unwind info) RVAs of each entry in `data`.
fn iter_entries(data: &[u8]) -> impl Iterator<Item = (u32, u32, u32)> {
    data.as_chunks::<RUNTIME_FUNCTION_SIZE>()
        .0
        .iter()
        .map(|entry| (get_u32(entry, 0), get_u32(entry, 1), get_u32(entry, 2)))
}

pub fn read_runtime_function(read: &mut Reader, image_base: u64, address: u64) -> Result<RuntimeFunction> {
    let data: [u8; RUNTIME_FUNCTION_SIZE] = read_bytes(read, address)?;
    let (begin, end, unwind_info) = (get_u32(&data, 0), get_u32(&data, 1), get_u32(&data, 2));
    Ok(RuntimeFunction { image_base, address, begin, end, unwind_info })
}

/// A table of RUNTIME_FUNCTIONs that the sample adds at runtime, for code outside loaded images.
///
/// RtlAddFunctionTable adds a table, and RtlInstallFunctionTableCallback adds a callback table.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FunctionTable {
    /// The address of the table, or the identifier of the callback table.
    pub identifier: u64,
    pub base: u64,
    /// The address range of the table.
    pub begin: u64,
    pub end: u64,
    pub count: u64,
    pub callback: u64,
}

/// Call `visit` with the index and the (begin, end, unwind info) RVAs of each entry, until it returns `false`.
///
/// The function reads about one page of entries at a time. So a count that is too large fails at the first unmapped
/// page, and the function does not try to read a very large range.
fn visit_function_table(
    read: &mut Reader,
    address: u64,
    count: u64,
    mut visit: impl FnMut(u64, (u32, u32, u32)) -> bool,
) -> Result<()> {
    let per_page = (0x1000 / RUNTIME_FUNCTION_SIZE) as u64;
    let mut first = 0;
    while first < count {
        let size = RUNTIME_FUNCTION_SIZE * per_page.min(count - first) as usize;
        let data = read(address.wrapping_add(first.wrapping_mul(RUNTIME_FUNCTION_SIZE as u64)), size)?;
        for (index, entry) in (first..).zip(iter_entries(&data)) {
            if !visit(index, entry) {
                return Ok(());
            }
        }
        first += per_page;
    }
    Ok(())
}

/// Get the (begin, end, unwind info) RVAs of a table of RUNTIME_FUNCTIONs.
pub fn read_function_table(read: &mut Reader, address: u64, count: u64) -> Result<Vec<(u32, u32, u32)>> {
    let mut entries = Vec::new();
    visit_function_table(read, address, count, |_, entry| {
        entries.push(entry);
        true
    })?;
    Ok(entries)
}

/// Find `pc` in a table that the sample added. The entries can be in any order, so the search is linear.
pub fn search_function_table(
    read: &mut Reader,
    table: &FunctionTable,
    pc: u64,
) -> Result<Option<RuntimeFunction>> {
    let mut found = None;
    let offset = pc.checked_sub(table.base);
    visit_function_table(read, table.identifier, table.count, |index, (begin, end, _)| {
        if offset.is_some_and(|offset| (begin.into()..end.into()).contains(&offset)) {
            found = Some(index);
        }
        found.is_none()
    })?;
    let get_address = |index: u64| table.identifier.wrapping_add(index * RUNTIME_FUNCTION_SIZE as u64);
    found.map(|index| read_runtime_function(read, table.base, get_address(index))).transpose()
}

/// Binary search the .pdata of the image for the function that contains `pc`.
pub fn lookup_function_entry(read: &mut Reader, image_base: u64, pc: u64) -> Result<Option<RuntimeFunction>> {
    if read(image_base, 2)? != b"MZ" {
        return Ok(None);
    }
    let nt = image_base.wrapping_add(read_u32(read, image_base.wrapping_add(0x3C))?.into());
    // PE32+ data directories start 0x70 bytes into the optional header (nt + 0x18)
    let directory: [u8; 8] =
        read_bytes(read, nt.wrapping_add(0x18 + 0x70 + 8 * IMAGE_DIRECTORY_ENTRY_EXCEPTION))?;
    let (rva, size) = (get_u32(&directory, 0), get_u32(&directory, 1) as usize);
    if rva == 0 {
        return Ok(None);
    }
    let table = image_base.wrapping_add(rva.into());
    let data = read(table, size - size % RUNTIME_FUNCTION_SIZE)?;
    let begins: Vec<u64> = iter_entries(&data).map(|(begin, _, _)| begin.into()).collect();
    let Some(offset) = pc.checked_sub(image_base) else { return Ok(None) };
    let Some(index) = bisect_right(&begins, offset).checked_sub(1) else { return Ok(None) };
    let address = table.wrapping_add((index * RUNTIME_FUNCTION_SIZE) as u64);
    let function = read_runtime_function(read, image_base, address)?;
    if !(function.begin.into()..function.end.into()).contains(&offset) {
        return Ok(None);
    }
    if function.unwind_info & 1 != 0 {
        // An indirect entry points at the primary RUNTIME_FUNCTION.
        let address = image_base.wrapping_add((function.unwind_info & !1).into());
        return read_runtime_function(read, image_base, address).map(Some);
    }
    Ok(Some(function))
}

/// Get the index after the values that are not more than `value`. The guest can give a table that is not sorted, so the
/// steps of the search are part of the result.
fn bisect_right(values: &[u64], value: u64) -> usize {
    let (mut low, mut high) = (0, values.len());
    while low < high {
        let middle = (low + high) / 2;
        if value < values[middle] {
            high = middle;
        } else {
            low = middle + 1;
        }
    }
    low
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnwindCode {
    pub prolog_offset: u8,
    pub op: u8,
    /// The register number, or the size class for `UWOP_ALLOC_*`.
    pub info: u8,
    /// The 16-bit or 32-bit value in the following slots, if any.
    pub operand: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnwindInfo {
    pub flags: u32,
    pub prolog_size: u8,
    pub frame_reg: u8,
    pub frame_offset: u8,
    pub codes: Vec<UnwindCode>,
    /// The address after the codes: the handler RVA and its data, or a chained RUNTIME_FUNCTION.
    pub trailer: u64,
}

/// Get the number of 16-bit slots that an unwind code uses.
fn get_slot_count(op: u8, info: u8) -> usize {
    match op {
        UWOP_ALLOC_LARGE if info != 0 => 3,
        UWOP_ALLOC_LARGE | UWOP_SAVE_NONVOL | UWOP_SAVE_XMM128 => 2,
        UWOP_SAVE_NONVOL_FAR | UWOP_SAVE_XMM128_FAR => 3,
        _ => 1,
    }
}

pub fn read_unwind_info(read: &mut Reader, address: u64) -> Result<UnwindInfo> {
    let [version_flags, prolog_size, count, frame] = read_bytes(read, address)?;
    let count = usize::from(count);
    let raw = read(address.wrapping_add(4), 2 * count)?;
    let mut codes = Vec::new();
    let mut slots = raw.as_slice();
    while let [prolog_offset, code, rest @ ..] = slots {
        let (op, info) = (code & 0xF, code >> 4);
        // The last code can miss a part of its operand.
        let (operand, rest) = rest.split_at((2 * (get_slot_count(op, info) - 1)).min(rest.len()));
        let operand = operand.iter().rev().fold(0, |value, byte| (value << 8) | u32::from(*byte));
        codes.push(UnwindCode { prolog_offset: *prolog_offset, op, info, operand });
        slots = rest;
    }
    Ok(UnwindInfo {
        flags: (version_flags >> 3).into(),
        prolog_size,
        frame_reg: frame & 0xF,
        frame_offset: frame >> 4,
        codes,
        trailer: address.wrapping_add(4 + 2 * ((count as u64 + 1) & !1)),
    })
}

/// Get the CONTEXT64 field for the register number of an unwind code.
fn get_gpr(context: &mut CONTEXT64, number: u8) -> &mut u64 {
    match number & 0xF {
        0 => &mut context.Rax,
        1 => &mut context.Rcx,
        2 => &mut context.Rdx,
        3 => &mut context.Rbx,
        4 => &mut context.Rsp,
        5 => &mut context.Rbp,
        6 => &mut context.Rsi,
        7 => &mut context.Rdi,
        8 => &mut context.R8,
        9 => &mut context.R9,
        10 => &mut context.R10,
        11 => &mut context.R11,
        12 => &mut context.R12,
        13 => &mut context.R13,
        14 => &mut context.R14,
        _ => &mut context.R15,
    }
}

fn get_xmm(context: &mut CONTEXT64, number: u8) -> &mut M128A {
    match number & 0xF {
        0 => &mut context.Xmm0,
        1 => &mut context.Xmm1,
        2 => &mut context.Xmm2,
        3 => &mut context.Xmm3,
        4 => &mut context.Xmm4,
        5 => &mut context.Xmm5,
        6 => &mut context.Xmm6,
        7 => &mut context.Xmm7,
        8 => &mut context.Xmm8,
        9 => &mut context.Xmm9,
        10 => &mut context.Xmm10,
        11 => &mut context.Xmm11,
        12 => &mut context.Xmm12,
        13 => &mut context.Xmm13,
        14 => &mut context.Xmm14,
        _ => &mut context.Xmm15,
    }
}

/// Get the offset of `pc` into the function as an unsigned value.
///
/// If `pc` is in a fragment of the function at a lower address than the function, the offset is very large, so `pc` is
/// past the prolog.
fn get_prolog_offset(function: &RuntimeFunction, pc: u64) -> u32 {
    pc.wrapping_sub(function.image_base).wrapping_sub(function.begin.into()) as u32
}

/// Get the address that the frame register gives.
fn get_frame_pointer(info: &UnwindInfo, context: &mut CONTEXT64) -> u64 {
    get_gpr(context, info.frame_reg).wrapping_sub(16 * u64::from(info.frame_offset))
}

/// Get the frame pointer, or rsp before the prolog sets it.
fn get_establisher_frame(info: &UnwindInfo, offset: u32, context: &mut CONTEXT64) -> u64 {
    let is_frame_set = offset >= info.prolog_size.into()
        || info.flags & UNW_FLAG_CHAININFO != 0
        || info.codes.iter().any(|code| code.op == UWOP_SET_FPREG && u32::from(code.prolog_offset) <= offset);
    if info.frame_reg != 0 && is_frame_set { get_frame_pointer(info, context) } else { context.Rsp }
}

/// Unwind one frame: update `context` in place to the state of the caller.
///
/// Return the establisher frame, and the handler of `handler_type` (`UNW_FLAG_EHANDLER` or `UNW_FLAG_UHANDLER`) if the
/// frame has one. A fragment of a function uses the handler of the primary entry at the end of its chain.
///
/// A `pc` in an epilogue unwinds as a `pc` in the body. Windows simulates the rest of the epilogue instead.
///
/// # Errors
/// `EmuError::Value` if the chain of unwind infos is too long, or an error of `read`.
pub fn virtual_unwind(
    read: &mut Reader,
    function: &RuntimeFunction,
    pc: u64,
    context: &mut CONTEXT64,
    handler_type: u32,
) -> Result<FrameInfo> {
    let base = function.image_base;
    let mut function = *function;
    let mut info = read_unwind_info(read, base.wrapping_add(function.unwind_info.into()))?;
    let frame = get_establisher_frame(&info, get_prolog_offset(&function, pc), context);

    let mut has_machine_frame = false;
    let mut chain_length = 1;
    loop {
        let offset = get_prolog_offset(&function, pc);
        for code in &info.codes {
            // The pc is in the prolog, before the instruction of this code.
            if u32::from(code.prolog_offset) > offset {
                continue;
            }
            let operand = u64::from(code.operand);
            match code.op {
                UWOP_PUSH_NONVOL => {
                    *get_gpr(context, code.info) = read_u64(read, context.Rsp)?;
                    context.Rsp = context.Rsp.wrapping_add(8);
                }
                UWOP_ALLOC_LARGE => {
                    let size = if code.info != 0 { operand } else { operand * 8 };
                    context.Rsp = context.Rsp.wrapping_add(size);
                }
                UWOP_ALLOC_SMALL => context.Rsp = context.Rsp.wrapping_add(u64::from(code.info) * 8 + 8),
                UWOP_SET_FPREG => context.Rsp = get_frame_pointer(&info, context),
                UWOP_SAVE_NONVOL => {
                    *get_gpr(context, code.info) = read_u64(read, frame.wrapping_add(operand * 8))?;
                }
                UWOP_SAVE_NONVOL_FAR => {
                    *get_gpr(context, code.info) = read_u64(read, frame.wrapping_add(operand))?;
                }
                UWOP_SAVE_XMM128 | UWOP_SAVE_XMM128_FAR => {
                    let scale = if code.op == UWOP_SAVE_XMM128 { 16 } else { 1 };
                    let value = u128::from_le_bytes(read_bytes(read, frame.wrapping_add(operand * scale))?);
                    let xmm = get_xmm(context, code.info);
                    xmm.Low = value as u64;
                    xmm.High = ((value >> 64) as u64) as _;
                }
                UWOP_PUSH_MACHFRAME => {
                    let sp = context.Rsp.wrapping_add(if code.info != 0 { 8 } else { 0 });
                    let rip = read_u64(read, sp)?;
                    context.Rsp = read_u64(read, sp.wrapping_add(24))?;
                    context.Rip = rip;
                    has_machine_frame = true;
                }
                _ => {}
            }
        }
        if info.flags & UNW_FLAG_CHAININFO == 0 {
            break;
        }
        function = read_runtime_function(read, base, info.trailer)?;
        info = read_unwind_info(read, base.wrapping_add(function.unwind_info.into()))?;
        if chain_length == MAX_CHAIN {
            bail!(Value, "unwind info chain of 0x{pc:x} is longer than {MAX_CHAIN}");
        }
        chain_length += 1;
    }

    let mut frame_info = FrameInfo { establisher_frame: frame, handler: 0, handler_data: 0 };
    if info.flags & handler_type != 0 && get_prolog_offset(&function, pc) >= info.prolog_size.into() {
        frame_info.handler = base.wrapping_add(read_u32(read, info.trailer)?.into());
        frame_info.handler_data = info.trailer.wrapping_add(4);
    }
    if !has_machine_frame {
        unwind_leaf(read, context)?;
    }
    Ok(frame_info)
}

/// Unwind a leaf function, which has no unwind data and has its return address at rsp.
pub fn unwind_leaf(read: &mut Reader, context: &mut CONTEXT64) -> Result<()> {
    context.Rip = read_u64(read, context.Rsp)?;
    context.Rsp = context.Rsp.wrapping_add(8);
    Ok(())
}

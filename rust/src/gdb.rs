//! A GDB Remote Serial Protocol (RSP) server for the emulator.
//!
//! The server implements the all-stop subset of RSP that GDB and IDA use. The emulator thread runs the commands that read
//! or change the target, and reads them from the socket itself while the target is stopped. While the target runs, a
//! second thread reads the socket, and stops the CPU engine when it gets Ctrl-C.
use std::{
    cell::{Cell, RefCell},
    collections::{HashMap, HashSet, VecDeque},
    io::{self, Read, Write},
    net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs},
    rc::Rc,
    sync::{
        Arc, Condvar, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use indexmap::{IndexMap, IndexSet};

use crate::{
    common::{HookId, PERM_MEM_WRITE},
    engines::{
        icicle_eng::EngineExit,
        vm::{CodeEntry, CodeRange, RangeEntries},
    },
    errors::{EmuError, Result},
    windows::winemu::{ExitEvent, ResumeAction, StopReason, WindowsEmulator},
    winenv::arch,
};

mod conditions;

const PACKET_SIZE: usize = 0x10000;
/// The signal number of an interrupt with Ctrl-C.
const SIGINT: u8 = 2;
const CTRL_C: u8 = 3;
/// The signal number of a fault. A client that passes this signal to the target gets no stops at faults, and the target
/// runs as it does without a debugger.
const SIGSEGV: u64 = 0xB;
/// How long the emulator thread polls the socket for the next command before it sleeps. A program that drives the
/// emulator sends its next command within some microseconds, and the system needs longer than that to wake a thread.
const POLL_TIME: Duration = Duration::from_micros(100);

const SOFTWARE_BREAKPOINT: u32 = 0;
const HARDWARE_BREAKPOINT: u32 = 1;
const WRITE_WATCHPOINT: u32 = 2;
const READ_WATCHPOINT: u32 = 3;
const ACCESS_WATCHPOINT: u32 = 4;

/// The trace state variables that a condition can read.
const INSTRUCTION_COUNT_VARIABLE: u16 = 1;
const PREVIOUS_PC_VARIABLE: u16 = 2;

const FEATURES: &[u8] = b"PacketSize=10000;qXfer:features:read+;qXfer:libraries:read+;\
    qXfer:exec-file:read+;qXfer:threads:read+;qXfer:memory-map:read+;\
    QStartNoAckMode+;binary-upload+;vContSupported+;swbreak+;hwbreak+;\
    ConditionalBreakpoints+;QCatchSyscalls+;QPassSignals+;QSpeakeasy.CodeRanges+;QSpeakeasy.NewCode+;QSpeakeasy.CatchApi+";

const VECTOR_TYPES: &str = concat!(
    r#"<vector id="v4f" type="ieee_single" count="4"/>"#,
    r#"<vector id="v2d" type="ieee_double" count="2"/>"#,
    r#"<vector id="v16i8" type="int8" count="16"/>"#,
    r#"<vector id="v8i16" type="int16" count="8"/>"#,
    r#"<vector id="v4i32" type="int32" count="4"/>"#,
    r#"<vector id="v2i64" type="int64" count="2"/>"#,
    r#"<union id="vec128"><field name="v4_float" type="v4f"/>"#,
    r#"<field name="v2_double" type="v2d"/><field name="v16_int8" type="v16i8"/>"#,
    r#"<field name="v8_int16" type="v8i16"/><field name="v4_int32" type="v4i32"/>"#,
    r#"<field name="v2_int64" type="v2i64"/><field name="uint128" type="uint128"/></union>"#
);

fn make_packet(payload: &[u8]) -> Vec<u8> {
    let mut packet = vec![b'$'];
    packet.extend(payload);
    packet.extend(format!("#{:02x}", get_checksum(payload)).bytes());
    packet
}

fn get_checksum(data: &[u8]) -> u8 {
    data.iter().fold(0, |sum, byte| sum.wrapping_add(*byte))
}

fn escape(data: &[u8]) -> Vec<u8> {
    let mut result = Vec::with_capacity(data.len());
    for byte in data {
        if b"$#}*".contains(byte) {
            result.extend([b'}', byte ^ 0x20]);
        } else {
            result.push(*byte);
        }
    }
    result
}

fn unescape(data: &[u8]) -> Vec<u8> {
    let mut result = Vec::with_capacity(data.len());
    let mut bytes = data.iter().copied();
    while let Some(byte) = bytes.next() {
        match (byte, bytes.len()) {
            (b'}', 1..) => result.extend(bytes.next().map(|byte| byte ^ 0x20)),
            _ => result.push(byte),
        }
    }
    result
}

fn encode_hex(data: &[u8]) -> Vec<u8> {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    data.iter().flat_map(|byte| [DIGITS[usize::from(byte >> 4)], DIGITS[usize::from(byte & 0xF)]]).collect()
}

/// Decode pairs of hex digits. Whitespace between the pairs is allowed.
fn decode_hex(text: &[u8]) -> Option<Vec<u8>> {
    let to_digit = |byte: u8| char::from(byte).to_digit(16).map(|digit| digit as u8);
    let mut result = Vec::with_capacity(text.len() / 2);
    let mut bytes = text.iter().copied();
    while let Some(byte) = bytes.next() {
        if !matches!(byte, b' ' | b'\t'..=b'\r') {
            result.push(to_digit(byte)? << 4 | to_digit(bytes.next()?)?);
        }
    }
    Some(result)
}

fn parse_hex(text: &[u8]) -> Option<u64> {
    // `from_str_radix` also accepts a sign.
    let digits = std::str::from_utf8(text).ok().filter(|text| !text.starts_with('+'))?;
    u64::from_str_radix(digits, 16).ok()
}

/// Split at the first `separator`.
fn split_once(data: &[u8], separator: u8) -> Option<(&[u8], &[u8])> {
    let index = data.iter().position(|byte| *byte == separator)?;
    Some((&data[..index], &data[index + 1..]))
}

/// Parse the `address,size` of a memory command.
fn parse_range(text: &[u8]) -> Option<(u64, usize)> {
    let (address, size) = split_once(text, b',')?;
    Some((parse_hex(address)?, usize::try_from(parse_hex(size)?).ok()?))
}

fn escape_xml(text: &str) -> String {
    let text = text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;");
    text.replace('"', "&quot;").replace('\'', "&#x27;")
}

fn describe_socket_error(error: &io::Error) -> EmuError {
    let text = error.to_string();
    let text = text.split(" (os error").next().unwrap_or_default();
    EmuError::Value(match (error.raw_os_error(), text.split_once("failed to lookup address information: ")) {
        (Some(number), _) => format!("[Errno {number}] {text}"),
        (None, Some((_, reason))) => {
            let number = match reason {
                "Name or service not known" => -2,
                "Temporary failure in name resolution" => -3,
                "Non-recoverable failure in name resolution" => -4,
                "No address associated with hostname" => -5,
                _ => return EmuError::Value(reason.to_owned()),
            };
            format!("[Errno {number}] {reason}")
        }
        (None, None) => text.to_owned(),
    })
}

/// How the server gets at a register of the engine.
#[derive(Clone, Debug, PartialEq, Eq)]
enum RegisterSource {
    Id(arch::Register),
    /// The name in the SLEIGH specification.
    Name(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RegisterGroup {
    None,
    X87,
    /// A control register of the x87 FPU.
    Float,
    Vector,
}

#[derive(Clone, Debug)]
struct RegisterInfo {
    name: String,
    source: RegisterSource,
    size: usize,
    group: RegisterGroup,
}

/// Get the registers in the order of the target description.
fn make_registers(is_x64: bool) -> Vec<RegisterInfo> {
    let mut registers = Vec::new();
    let mut add = |name: &str, source, size, group| {
        registers.push(RegisterInfo { name: name.to_owned(), source, size, group });
    };
    let general: &[&str] = if is_x64 {
        &[
            "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11", "r12", "r13",
            "r14", "r15", "rip",
        ]
    } else {
        &["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi", "eip"]
    };
    for name in general {
        let register = arch::lookup_register(name).expect("the register table has each general register");
        add(name, RegisterSource::Id(register), if is_x64 { 8 } else { 4 }, RegisterGroup::None);
    }
    for (name, register) in [
        ("eflags", arch::X86_REG_EFLAGS),
        ("cs", arch::X86_REG_CS),
        ("ss", arch::X86_REG_SS),
        ("ds", arch::X86_REG_DS),
        ("es", arch::X86_REG_ES),
        ("fs", arch::X86_REG_FS),
        ("gs", arch::X86_REG_GS),
    ] {
        add(name, RegisterSource::Id(register), 4, RegisterGroup::None);
    }
    for index in 0..8 {
        let source = RegisterSource::Id(arch::X86_REG_FP0 + index);
        add(&format!("st{index}"), source, 10, RegisterGroup::X87);
    }
    let named = |name: &str| RegisterSource::Name(name.to_owned());
    for (name, source) in [
        ("fctrl", RegisterSource::Id(arch::X86_REG_FPCW)),
        ("fstat", RegisterSource::Id(arch::X86_REG_FPSW)),
        ("ftag", RegisterSource::Id(arch::X86_REG_FPTAG)),
        ("fiseg", named("FPUPointerSelector")),
        ("fioff", named("FPUInstructionPointer")),
        ("foseg", named("FPUDataSelector")),
        ("fooff", named("FPUDataPointer")),
        ("fop", named("FPULastInstructionOpcode")),
    ] {
        add(name, source, 4, RegisterGroup::Float);
    }
    for index in 0..if is_x64 { 16 } else { 8 } {
        add(&format!("xmm{index}"), named(&format!("XMM{index}")), 16, RegisterGroup::Vector);
    }
    add("mxcsr", RegisterSource::Id(arch::X86_REG_MXCSR), 4, RegisterGroup::Vector);
    registers
}

/// The stop of the target, which both threads can request.
#[derive(Default)]
struct StopState {
    is_running: bool,
    is_pending: bool,
    reason: StopReason,
    has_library_change: bool,
}

/// The data from the client. A thread that reads the socket holds the lock of its input.
#[derive(Default)]
struct Input {
    /// The start of a packet that is not complete.
    data: Vec<u8>,
    packets: VecDeque<Vec<u8>>,
    is_at_end: bool,
}

/// The parts of the server that both threads use.
struct Connection {
    client: TcpStream,
    input: Mutex<Input>,
    /// The packets that the server did not send yet. It sends the replies to the packets of one read together.
    output: Mutex<Vec<u8>>,
    stop: Mutex<StopState>,
    /// Wakes the thread that reads the socket while the target runs.
    has_resumed: Condvar,
    is_closed: AtomicBool,
    has_no_acks: AtomicBool,
    last_packet: Mutex<Option<Vec<u8>>>,
    exit_event: ExitEvent,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn is_watch(reason: &StopReason) -> bool {
    ["watch", "rwatch", "awatch"].contains(&reason.kind)
}

impl Connection {
    fn send(&self, data: &[u8]) {
        lock(&self.output).extend(data);
    }

    fn flush(&self) -> io::Result<()> {
        let mut output = lock(&self.output);
        (&self.client).write_all(&std::mem::take(&mut *output))
    }

    fn reply(&self, payload: &[u8]) {
        let packet = make_packet(payload);
        self.send(&packet);
        *lock(&self.last_packet) = Some(packet);
    }

    /// Request a stop of the target, if it runs and has no other stop.
    fn request_stop(&self, reason: StopReason) {
        // A memory hook runs before the instruction completes. A stop there would run the instruction again after a resume.
        // So `Target::on_access` lets the engine stop when the instruction ends.
        let stops_engine = !is_watch(&reason);
        {
            let mut stop = lock(&self.stop);
            if !stop.is_running || stop.is_pending {
                return;
            }
            stop.reason = reason;
            stop.is_pending = true;
        }
        if stops_engine {
            self.exit_event.stop_engine();
        }
    }

    fn get_pending_stop(&self) -> Option<StopReason> {
        let stop = lock(&self.stop);
        stop.is_pending.then(|| stop.reason.clone())
    }

    fn set_running(&self) {
        let mut input = lock(&self.input);
        lock(&self.stop).is_running = true;
        self.has_resumed.notify_all();
        // The client can send Ctrl-C directly after the command that resumes the target.
        if input.packets.front().is_some_and(|packet| packet == &[CTRL_C]) {
            input.packets.pop_front();
            self.interrupt(&mut input.packets);
        }
    }

    fn interrupt(&self, packets: &mut VecDeque<Vec<u8>>) {
        let is_running = lock(&self.stop).is_running;
        if is_running {
            self.request_stop(StopReason { signal: SIGINT, ..StopReason::new("interrupt") });
        } else {
            packets.push_back(vec![CTRL_C]);
        }
    }

    /// Get the next packet while the target is stopped. Return `None` if the client disconnected.
    fn receive(&self) -> Option<Vec<u8>> {
        // The other thread can wait for data with the lock, and the client can wait for the output.
        let mut input = match self.input.try_lock() {
            Ok(input) => input,
            Err(_) => {
                self.flush().ok()?;
                lock(&self.input)
            }
        };
        loop {
            if let Some(packet) = input.packets.pop_front() {
                return Some(packet);
            }
            self.flush().ok()?;
            if input.is_at_end {
                return None;
            }
            self.poll();
            input.is_at_end = !self.read_packets(&mut input).unwrap_or(false);
        }
    }

    /// Wait up to `POLL_TIME` for data from the client, without a sleep.
    #[cfg(unix)]
    fn poll(&self) {
        use rustix::net::{RecvFlags, recv};
        let started = Instant::now();
        while recv(&self.client, &mut [0u8; 1][..], RecvFlags::PEEK | RecvFlags::DONTWAIT).is_err()
            && started.elapsed() < POLL_TIME
        {
            std::hint::spin_loop();
        }
    }

    #[cfg(not(unix))]
    fn poll(&self) {}

    /// Read data from the client, and add the complete packets to the input. Return `false` at the end of the data.
    fn read_packets(&self, input: &mut Input) -> io::Result<bool> {
        let mut data = vec![0; PACKET_SIZE];
        let size = (&self.client).read(&mut data)?;
        if size == 0 {
            return Ok(false);
        }
        input.data.extend(&data[..size]);
        let consumed = self.handle_input(&input.data, &mut input.packets);
        input.data.drain(..consumed);
        if input.data.len() > PACKET_SIZE + 4 {
            log::warn!("Closing GDB connection after oversized or incomplete RSP packet");
            return Ok(false);
        }
        Ok(true)
    }

    /// Read the packets that come while the target runs, until the client disconnects or the server closes.
    fn watch_input(&self) {
        while !self.is_closed.load(Ordering::Relaxed) {
            let is_idle = |stop: &mut StopState| !stop.is_running && !self.is_closed.load(Ordering::Relaxed);
            drop(self.has_resumed.wait_while(lock(&self.stop), is_idle));
            // The data can come after the target stopped. Then it is for the emulator thread.
            let is_open = self.client.peek(&mut [0]).is_ok_and(|size| size > 0);
            if !lock(&self.stop).is_running {
                continue;
            }
            let mut input = lock(&self.input);
            if !lock(&self.stop).is_running {
                continue;
            }
            input.is_at_end |= !is_open || !self.read_packets(&mut input).unwrap_or(false);
            if input.is_at_end || self.flush().is_err() {
                // The client disconnected, so stop the run. `command_loop` then detaches.
                self.request_stop(StopReason { signal: SIGINT, ..StopReason::new("interrupt") });
                return;
            }
        }
    }

    /// Handle the complete packets at the start of `buffer`. Return their size.
    fn handle_input(&self, buffer: &[u8], packets: &mut VecDeque<Vec<u8>>) -> usize {
        let mut position = 0;
        while let Some(byte) = buffer.get(position) {
            match byte {
                &CTRL_C => self.interrupt(packets),
                b'-' => {
                    let packet = lock(&self.last_packet).clone();
                    self.send(&packet.unwrap_or_default());
                }
                b'$' => {
                    let Some(packet) = Packet::parse(&buffer[position..]) else { return position };
                    let has_acks = !self.has_no_acks.load(Ordering::Relaxed);
                    if has_acks {
                        self.send(if packet.is_valid { b"+" } else { b"-" });
                    }
                    if packet.is_valid {
                        packets.push_back(packet.payload);
                    }
                    position += packet.size;
                    continue;
                }
                _ => {}
            }
            position += 1;
        }
        position
    }
}

struct Packet {
    payload: Vec<u8>,
    is_valid: bool,
    /// The size of the packet in the input.
    size: usize,
}

impl Packet {
    /// Parse the packet at the start of `buffer`, which starts with `$`. Return `None` if it is not complete.
    fn parse(buffer: &[u8]) -> Option<Self> {
        let marker = buffer.iter().position(|byte| *byte == b'#')?;
        let checksum = parse_hex(buffer.get(marker + 1..marker + 3)?);
        let encoded = &buffer[1..marker];
        let is_valid = encoded.len() <= PACKET_SIZE
            && !encoded.ends_with(b"}")
            && checksum == Some(get_checksum(encoded).into());
        Some(Self { payload: unescape(encoded), is_valid, size: marker + 3 })
    }
}

/// An address and a size.
type Range = (u64, u64);
/// The address, the size and the type of an execution breakpoint.
type ExecutionBreakpoint = (u64, u64, u32);
/// Expressions of `conditions::evaluate`. The breakpoint stops if there is none, or if one of them is true.
type Conditions = Vec<Vec<u8>>;

/// The breakpoints of the client. The hooks of the emulator check them.
#[derive(Default)]
struct BreakpointState {
    execution: IndexMap<ExecutionBreakpoint, Conditions>,
    /// The types of the breakpoints with a size of 1, by address, so that `on_code` scans only the larger breakpoints.
    execution_addresses: HashMap<u64, u32>,
    write_watchpoints: IndexSet<Range>,
    read_watchpoints: IndexSet<Range>,
    access_watchpoints: IndexSet<Range>,
    /// Whether the hooks of the emulator must follow a change.
    has_changed: bool,
}

/// Join the ranges that overlap or touch, so that no instruction and no access calls two hooks. The ranges start with an
/// address and a size, and the result has inclusive ends.
fn merge_ranges(ranges: impl Iterator<Item = Range>) -> Vec<Range> {
    let mut ranges: Vec<Range> = ranges.collect();
    ranges.sort_unstable();
    let mut merged: Vec<Range> = Vec::new();
    for (begin, size) in ranges {
        let end = begin.saturating_add(size - 1);
        match merged.last_mut() {
            Some(last) if begin <= last.1.saturating_add(1) => last.1 = last.1.max(end),
            _ => merged.push((begin, end)),
        }
    }
    merged
}

impl BreakpointState {
    fn change(&mut self, kind: u32, address: u64, size: u64, conditions: Option<Conditions>) {
        fn update<T: std::hash::Hash + Eq>(set: &mut IndexSet<T>, value: T, is_set: bool) {
            if is_set {
                set.insert(value);
            } else {
                set.shift_remove(&value);
            }
        }
        self.has_changed = true;
        let is_set = conditions.is_some();
        match kind {
            WRITE_WATCHPOINT => update(&mut self.write_watchpoints, (address, size), is_set),
            READ_WATCHPOINT => update(&mut self.read_watchpoints, (address, size), is_set),
            ACCESS_WATCHPOINT => update(&mut self.access_watchpoints, (address, size), is_set),
            _ => {
                match conditions {
                    Some(conditions) => self.execution.insert((address, size, kind), conditions),
                    None => self.execution.shift_remove(&(address, size, kind)),
                };
                let kinds = [SOFTWARE_BREAKPOINT, HARDWARE_BREAKPOINT];
                match kinds.into_iter().find(|kind| self.execution.contains_key(&(address, 1, *kind))) {
                    Some(kind) => self.execution_addresses.insert(address, kind),
                    None => self.execution_addresses.remove(&address),
                };
            }
        }
    }

    /// Get the inclusive address ranges of the hooks that the breakpoints and the watchpoints need.
    fn get_hook_ranges(&self) -> HashSet<(Event, Range)> {
        let execution = merge_ranges(self.execution.keys().map(|(begin, size, _)| (*begin, *size)));
        let with_access =
            |ranges: &IndexSet<Range>| merge_ranges(ranges.iter().chain(&self.access_watchpoints).copied());
        let events = [
            (Event::Execution, execution),
            (Event::Read, with_access(&self.read_watchpoints)),
            (Event::Write, with_access(&self.write_watchpoints)),
        ];
        events
            .into_iter()
            .flat_map(|(event, ranges)| ranges.into_iter().map(move |range| (event, range)))
            .collect()
    }

    /// Find a breakpoint at an address whose conditions `is_met` accepts, and get its type.
    fn find_execution_breakpoint(
        &self,
        address: u64,
        mut is_met: impl FnMut(&Conditions) -> bool,
    ) -> Option<u32> {
        let single = self.execution_addresses.contains_key(&address).then(|| {
            [SOFTWARE_BREAKPOINT, HARDWARE_BREAKPOINT]
                .into_iter()
                .find(|kind| self.execution.get(&(address, 1, *kind)).is_some_and(&mut is_met))
        });
        single.flatten().or_else(|| {
            let mut large = self
                .execution
                .iter()
                .filter(|((begin, size, _), _)| *size > 1 && *begin <= address && address - begin < *size);
            large.find(|(_, conditions)| is_met(conditions)).map(|((_, _, kind), _)| *kind)
        })
    }

    /// Get the stop of a memory access that a watchpoint covers.
    fn get_watch_stop(&self, address: u64, size: u32, is_write: bool) -> Option<StopReason> {
        let (watchpoints, kind) =
            if is_write { (&self.write_watchpoints, "watch") } else { (&self.read_watchpoints, "rwatch") };
        let find = |watchpoints| find_watchpoint(watchpoints, address, size);
        let (kind, address) = match find(&self.access_watchpoints) {
            Some(address) => ("awatch", address),
            None => (kind, find(watchpoints)?),
        };
        Some(StopReason { address: Some(address), ..StopReason::new(kind) })
    }
}

/// Get the first address of the access in a watchpoint that the access overlaps.
///
/// Clients find the watchpoint of a stop by this address, so it must be in the watched range.
fn find_watchpoint(watchpoints: &IndexSet<Range>, address: u64, size: u32) -> Option<u64> {
    let last = address.saturating_add(u64::from(size).max(1) - 1);
    let overlaps = |(begin, length): &&Range| {
        size > 0 && *begin <= last && (address < *begin || address - begin < *length)
    };
    watchpoints.iter().find(overlaps).map(|(begin, _)| address.max(*begin))
}

/// The state that the hooks of the emulator share with the server.
struct Target {
    breakpoints: RefCell<BreakpointState>,
    /// The pc where the client resumed. The first instruction there does not hit its breakpoint, so a resume from a
    /// breakpoint stop does not stop again at once.
    resume_pc: Cell<Option<u64>>,
    /// The number and the size of each register in the target description, for the conditions.
    registers: Vec<RegisterInfo>,
    /// The conditions of the code ranges whose entries stop the target, by the begin of the range.
    range_conditions: RefCell<HashMap<u64, Conditions>>,
    /// The APIs whose calls stop the target, as `dll.name` or `name` in lower case. An empty set has all APIs.
    caught_apis: RefCell<Option<HashSet<String>>>,
    /// The numbers of the system calls that stop the target. An empty set has all system calls.
    caught_syscalls: RefCell<Option<HashSet<u64>>>,
    /// The address of the API or of the `syscall` instruction where the target stopped. The call runs at the next resume.
    reported_call: Cell<Option<u64>>,
    /// The begin and the end of the range of the last `vCont;r`, while the target steps in it.
    step_range: Cell<Option<(u64, u64)>>,
    /// The records of new code that the client did not read yet.
    new_code: RefCell<VecDeque<CodeEntry>>,
}

/// The state that a condition reads.
struct ConditionSource<'a> {
    emu: &'a mut WindowsEmulator,
    registers: &'a [RegisterInfo],
}

impl conditions::ValueSource for ConditionSource<'_> {
    fn read_register(&self, index: u16) -> Option<u64> {
        let register = self.registers.get(usize::from(index))?;
        let RegisterSource::Id(id) = register.source else { return None };
        self.emu.emu_eng.reg_read(id).ok()
    }

    fn read_variable(&self, index: u16) -> Option<u64> {
        match index {
            INSTRUCTION_COUNT_VARIABLE => Some(self.emu.emu_eng.instruction_count()),
            PREVIOUS_PC_VARIABLE => self.emu.emu_eng.last_instruction(),
            _ => None,
        }
    }

    fn read_memory(&mut self, address: u64, size: usize) -> Option<Vec<u8>> {
        self.emu.mem_read(address, size).ok()
    }
}

impl Target {
    /// Whether a breakpoint with these conditions stops the target. A condition that fails stops it too, so that the client
    /// sees the problem.
    fn is_met(&self, emu: &mut WindowsEmulator, conditions: &Conditions) -> bool {
        let mut source = ConditionSource { emu, registers: &self.registers };
        conditions.is_empty()
            || conditions.iter().any(|code| conditions::evaluate(code, &mut source) != Some(0))
    }

    fn on_code(&self, connection: &Connection, emu: &mut WindowsEmulator, address: u64) {
        if self.resume_pc.get() == Some(address) {
            self.resume_pc.set(None);
            return;
        }
        let breakpoints = self.breakpoints.borrow();
        let kind = breakpoints.find_execution_breakpoint(address, |conditions| self.is_met(emu, conditions));
        if let Some(kind) = kind {
            let kind = if kind == SOFTWARE_BREAKPOINT { "swbreak" } else { "hwbreak" };
            connection.request_stop(StopReason { address: Some(address), ..StopReason::new(kind) });
        }
    }

    fn on_access(
        &self,
        connection: &Connection,
        emu: &mut WindowsEmulator,
        address: u64,
        size: u32,
        is_write: bool,
    ) {
        let stop = self.breakpoints.borrow().get_watch_stop(address, size, is_write);
        if let Some(reason) = stop {
            connection.request_stop(reason);
            emu.emu_eng.stop_after_instruction();
        }
    }
}

/// What a hook of the server reports.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Event {
    Execution,
    Read,
    Write,
}

/// The hooks that the server added to the emulator, by their event and their inclusive address range.
type ServerHooks = HashMap<(Event, Range), HookId>;

/// An all-stop RSP server that reads and changes the state of a `WindowsEmulator`.
pub struct GdbServer {
    connection: Arc<Connection>,
    target: Rc<Target>,
    /// The socket stays open until `close`.
    listener: RefCell<Option<TcpListener>>,
    hooks: RefCell<ServerHooks>,
    module_listener: HookId,
}

/// The effect of a command: a resume of the target, or `None` if it stays stopped.
type CommandResult = Option<ResumeAction>;

impl GdbServer {
    /// Listen on `host` and `port`, and wait for a client.
    ///
    /// # Errors
    /// `Value`: if the server cannot listen on the address.
    pub fn start(emu: &mut WindowsEmulator, port: u16, host: &str) -> Result<Self> {
        if !["127.0.0.1", "localhost"].contains(&host) {
            log::warn!("GDB RSP is unauthenticated; exposing it on {host} permits target modification");
        }
        let addresses: Vec<SocketAddr> = if host.is_empty() {
            vec![(Ipv4Addr::UNSPECIFIED, port).into()]
        } else {
            let addresses = (host, port).to_socket_addrs().map_err(|error| describe_socket_error(&error))?;
            addresses.filter(SocketAddr::is_ipv4).collect()
        };
        let listener = TcpListener::bind(&*addresses).map_err(|error| describe_socket_error(&error))?;
        log::info!("Native GDB server listening on {host}:{port}, waiting for connection...");
        let (client, address) = listener.accept().map_err(|error| describe_socket_error(&error))?;
        log::info!("GDB client connected from {address}");
        // A small reply must not wait for the acknowledgement of the last one.
        let _ = client.set_nodelay(true);

        let connection = Arc::new(Connection {
            client,
            input: Mutex::default(),
            output: Mutex::default(),
            stop: Mutex::default(),
            has_resumed: Condvar::new(),
            is_closed: AtomicBool::default(),
            has_no_acks: AtomicBool::default(),
            last_packet: Mutex::default(),
            exit_event: emu.exit_event.clone(),
        });
        let target = Rc::new(Target {
            breakpoints: RefCell::default(),
            resume_pc: Cell::default(),
            registers: make_registers(emu.is_x64()),
            range_conditions: RefCell::default(),
            step_range: Cell::default(),
            caught_apis: RefCell::default(),
            caught_syscalls: RefCell::default(),
            reported_call: Cell::default(),
            new_code: RefCell::default(),
        });

        emu.next_hook_id += 1;
        let module_listener = HookId(emu.next_hook_id);
        let listener_connection = connection.clone();
        let on_module_change = move || {
            lock(&listener_connection.stop).has_library_change = true;
            listener_connection.request_stop(StopReason::new("library"));
        };
        emu.module_change_listeners.push((module_listener, Rc::new(on_module_change)));

        let reader = connection.clone();
        let read = move || reader.watch_input();
        let thread = std::thread::Builder::new().name("speakeasy-gdb-reader".to_owned()).spawn(read);
        thread.map_err(|error| describe_socket_error(&error))?;

        Ok(Self {
            connection,
            target,
            listener: RefCell::new(Some(listener)),
            hooks: RefCell::default(),
            module_listener,
        })
    }

    /// Add a hook for an event in an inclusive address range.
    fn add_hook(&self, emu: &mut WindowsEmulator, event: Event, (begin, end): Range) -> HookId {
        let (connection, target) = (self.connection.clone(), self.target.clone());
        if event == Event::Execution {
            let on_code = move |emu: &mut WindowsEmulator, address, _| {
                target.on_code(&connection, emu, address);
                Ok(())
            };
            return emu.add_code_hook(on_code, begin, end);
        }
        let is_write = event == Event::Write;
        let on_access = move |emu: &mut WindowsEmulator, _, address, size, _| {
            target.on_access(&connection, emu, address, size, is_write);
            Ok(true)
        };
        if is_write {
            emu.add_mem_write_hook(on_access, begin, end)
        } else {
            emu.add_mem_read_hook(on_access, begin, end)
        }
    }

    /// Give the emulator the hooks for the breakpoints and the watchpoints, if they changed since the last run.
    ///
    /// Each hook covers only the addresses of its breakpoints, so the other code and the other accesses keep their speed.
    fn refresh_hooks(&self, emu: &mut WindowsEmulator) {
        let mut breakpoints = self.target.breakpoints.borrow_mut();
        if !std::mem::take(&mut breakpoints.has_changed) {
            return;
        }
        let wanted = breakpoints.get_hook_ranges();
        let mut hooks = self.hooks.borrow_mut();
        hooks.retain(|key, hook| {
            let is_wanted = wanted.contains(key);
            if !is_wanted {
                // The hook is only in the emulator and in this map.
                let _ = emu.remove_hook(*hook);
            }
            is_wanted
        });
        for (event, range) in wanted {
            hooks.entry((event, range)).or_insert_with(|| self.add_hook(emu, event, range));
        }
    }

    fn notify(&self, kind: char, code: u8) {
        if !self.connection.is_closed.load(Ordering::Relaxed) {
            // The client can close the connection before the end of the emulation.
            self.connection.reply(format!("{kind}{code:02x}").as_bytes());
            let _ = self.connection.flush();
        }
    }

    /// Tell the client that the target exited.
    pub fn notify_exit(&self, code: u8) {
        self.notify('W', code);
    }

    /// Tell the client that a signal ended the target.
    pub fn notify_signal(&self, signal: u8) {
        self.notify('X', signal);
    }

    /// Close the connection, and remove the hooks from the emulator. More than one call is allowed.
    pub fn close(&self, emu: &mut WindowsEmulator) {
        {
            let _stop = lock(&self.connection.stop);
            self.connection.is_closed.store(true, Ordering::Relaxed);
            self.connection.has_resumed.notify_all();
        }
        let _ = self.connection.client.shutdown(Shutdown::Both);
        self.listener.borrow_mut().take();
        emu.module_change_listeners.retain(|(id, _)| *id != self.module_listener);
        for (_, hook) in self.hooks.borrow_mut().drain() {
            let _ = emu.remove_hook(hook);
        }
    }

    // Execution

    /// Report the stop to the client, then run its commands until one resumes the target.
    pub fn command_loop(&self, emu: &mut WindowsEmulator, reason: Option<StopReason>) -> ResumeAction {
        const DETACH: ResumeAction = ResumeAction { step: false, detach: true, kill: false };
        if let Some(reason) = reason {
            lock(&self.connection.stop).reason = reason.clone();
            self.reply(&self.render_stop_reply(emu, &reason));
        }
        {
            let mut stop = lock(&self.connection.stop);
            stop.is_running = false;
            stop.is_pending = false;
        }
        while !self.connection.is_closed.load(Ordering::Relaxed) {
            let Some(payload) = self.connection.receive() else { return DETACH };
            if let Some(action) = self.handle_command(emu, &payload) {
                if self.connection.flush().is_err() {
                    return DETACH;
                }
                if !payload.starts_with(b"vCont;r") && self.target.step_range.take().is_some() {
                    emu.emu_eng.set_code_ranges(Vec::new());
                }
                if !action.detach && !action.kill {
                    // The target runs from now, so that a Ctrl-C before `begin_run` gives a pending interrupt and not a
                    // `?` command.
                    self.connection.set_running();
                    self.target.resume_pc.set(Some(emu.get_pc()));
                }
                return action;
            }
        }
        DETACH
    }

    /// Prepare the run of the target after a resume. Return `false` if a stop is pending already.
    pub fn begin_run(&self, emu: &mut WindowsEmulator, _action: ResumeAction) -> bool {
        {
            let mut stop = lock(&self.connection.stop);
            stop.is_running = true;
            if stop.is_pending {
                return false;
            }
            stop.reason = StopReason::default();
        }
        if self.target.resume_pc.get() != Some(emu.get_pc()) {
            // A run that starts at another pc, such as the run after a fault, skips no breakpoint.
            self.target.resume_pc.set(None);
        }
        if self.target.reported_call.get() != Some(emu.get_pc()) {
            self.target.reported_call.set(None);
        }
        self.refresh_hooks(emu);
        true
    }

    /// End the run of the target. Return the reason why it stopped, if it stopped for the client.
    pub fn finish_run(&self, action: ResumeAction) -> Option<StopReason> {
        // A later run that starts on a breakpoint hits it.
        self.target.resume_pc.set(None);
        let mut stop = lock(&self.connection.stop);
        stop.is_running = false;
        if stop.is_pending {
            return Some(stop.reason.clone());
        }
        action.step.then(|| StopReason::new("step"))
    }

    /// Stop the target at an exit of the engine that the client asked for. Return `false` if it does not stop.
    pub fn stop_at_engine_exit(&self, emu: &mut WindowsEmulator, exit: &EngineExit) -> bool {
        let reason = match *exit {
            EngineExit::EnteredRange { address } if self.target.step_range.get().is_some() => {
                // If the address is an API, this is the stop for its call.
                self.target.reported_call.set(Some(address));
                StopReason::new("step")
            }
            EngineExit::EnteredRange { address } => {
                let conditions = self.target.range_conditions.borrow();
                let ranges = emu.emu_eng.code_ranges();
                let range = ranges.iter().find(|(range, _)| range.begin <= address && address <= range.end);
                let begin = range.map(|(range, _)| range.begin);
                if !begin
                    .and_then(|begin| conditions.get(&begin))
                    .is_none_or(|conditions| self.target.is_met(emu, conditions))
                {
                    return false;
                }
                StopReason::at("entered", address)
            }
            EngineExit::NewCode { address } => StopReason::at("newcode", address),
            EngineExit::Syscall | EngineExit::Sysenter => {
                let number = emu.emu_eng.reg_read(arch::X86_REG_EAX).unwrap_or_default();
                let is_caught = self
                    .target
                    .caught_syscalls
                    .borrow()
                    .as_ref()
                    .is_some_and(|numbers| numbers.is_empty() || numbers.contains(&number));
                if !self.report_call(emu.get_pc(), is_caught) {
                    return false;
                }
                StopReason::at("syscall_entry", number)
            }
            _ => return false,
        };
        self.request_stop(reason);
        true
    }

    /// Stop the target at the call of an API that the client catches. Return `false` if it does not stop.
    pub fn stop_at_api(&self, emu: &WindowsEmulator, dll: &str, name: &str, address: u64) -> bool {
        let is_caught = self.target.caught_apis.borrow().as_ref().is_some_and(|names| {
            let name = name.to_lowercase();
            names.is_empty()
                || names.contains(&name)
                || names.contains(&format!("{dll}.{name}").to_lowercase())
        });
        let is_stepping = self.target.step_range.get().is_some();
        if !self.report_call(address, is_caught || is_stepping) {
            return false;
        }
        if !is_caught {
            self.request_stop(StopReason::new("step"));
            return true;
        }
        let detail = Some(format!("{dll}.{name},{:x}", emu.emu_eng.instruction_count()));
        self.request_stop(StopReason { detail, ..StopReason::at("api", address) });
        true
    }

    /// Whether a call that the client catches must stop now, because it did not stop yet.
    fn report_call(&self, address: u64, is_caught: bool) -> bool {
        let is_reported = self.target.reported_call.take() == Some(address);
        if is_reported || !is_caught {
            return false;
        }
        self.target.reported_call.set(Some(address));
        true
    }

    /// Request a stop of the target, if it runs and has no other stop.
    pub fn request_stop(&self, reason: StopReason) {
        self.connection.request_stop(reason);
    }

    pub fn has_pending_stop(&self) -> bool {
        lock(&self.connection.stop).is_pending
    }

    /// Get whether the engine must stop before its next instruction or memory access.
    ///
    /// A watch stop is not such a stop, because the instruction that accesses the memory must complete.
    pub fn has_immediate_stop(&self) -> bool {
        self.connection.get_pending_stop().is_some_and(|reason| !is_watch(&reason))
    }

    // Commands

    fn reply(&self, payload: &[u8]) {
        self.connection.reply(payload);
    }

    /// Send the data of a command, or an error if the command failed.
    fn reply_result(&self, result: Option<Vec<u8>>) -> CommandResult {
        self.reply(result.as_deref().unwrap_or(b"E01"));
        None
    }

    fn handle_command(&self, emu: &mut WindowsEmulator, payload: &[u8]) -> CommandResult {
        const OK: &[u8] = b"OK";
        let get_status = |is_valid: bool| if is_valid { OK } else { b"E01" };
        let (kind, rest) = payload.split_at(payload.len().min(1));
        let response: &[u8] = match payload {
            _ if payload.starts_with(b"qSupported") => FEATURES,
            b"QStartNoAckMode" => {
                self.connection.has_no_acks.store(true, Ordering::Relaxed);
                OK
            }
            b"?" | [CTRL_C] => {
                let reason = lock(&self.connection.stop).reason.clone();
                return self.reply_result(Some(self.render_stop_reply(emu, &reason)));
            }
            b"g" => return self.reply_result(self.read_registers(emu)),
            [b'G', ..] => return self.reply_result(self.write_registers(emu, rest)),
            [b'p', ..] => return self.reply_result(self.read_register(emu, rest)),
            [b'P', ..] => return self.reply_result(self.write_register(emu, rest)),
            [b'm', ..] => return self.reply_result(self.read_memory(emu, rest)),
            [b'x', ..] => return self.reply_result(self.read_binary_memory(emu, rest)),
            [b'M', ..] => {
                let write = split_once(rest, b':').and_then(|(info, data)| Some((info, decode_hex(data)?)));
                return self.reply_result(write.and_then(|(info, data)| self.write_memory(emu, info, &data)));
            }
            [b'X', ..] => {
                let write = split_once(rest, b':');
                return self.reply_result(write.and_then(|(info, data)| self.write_memory(emu, info, data)));
            }
            [b'Z' | b'z', ..] => return self.reply_result(self.change_breakpoint(payload)),
            _ if payload.starts_with(b"qXfer:") => match self.handle_xfer(emu, &payload[6..]) {
                Some(mut response) => {
                    let data = escape(&response[1..]);
                    response.truncate(1);
                    response.extend(data);
                    return self.reply_result(Some(response));
                }
                None => b"",
            },
            b"qAttached" => b"1",
            _ if payload.starts_with(b"qAttached:") => b"1",
            b"qC" => b"QC1",
            b"qfThreadInfo" => b"m1",
            b"qsThreadInfo" => b"l",
            _ if payload.starts_with(b"qGetTIBAddr:") => {
                return self.reply_result(Some(format!("{:x}", get_teb_address(emu)).into_bytes()));
            }
            _ if payload.starts_with(b"qSymbol") => OK,
            _ if payload.starts_with(b"QPassSignals:") => {
                let mut signals = payload[13..].split(|byte| *byte == b';').map(parse_hex);
                emu.should_stop_on_faults = !signals.any(|signal| signal == Some(SIGSEGV));
                OK
            }
            _ if payload.starts_with(b"QCatchSyscalls:") => {
                let caught = parse_catch(&payload[15..], parse_hex);
                return self.reply_result(caught.map(|caught| {
                    self.target.caught_syscalls.replace(caught);
                    OK.to_vec()
                }));
            }
            _ if payload.starts_with(b"QSpeakeasy.CatchApi:") => {
                let parse_name = |name: &[u8]| Some(String::from_utf8_lossy(name).to_lowercase());
                let caught = parse_catch(&payload[20..], parse_name);
                return self.reply_result(caught.map(|caught| {
                    self.target.caught_apis.replace(caught);
                    OK.to_vec()
                }));
            }
            _ if payload.starts_with(b"QSpeakeasy.CodeRanges:") => {
                return self.reply_result(self.set_code_ranges(emu, &payload[22..]));
            }
            b"qSpeakeasy.CodeRanges" => return self.reply_result(Some(render_code_ranges(emu))),
            _ if payload.starts_with(b"QSpeakeasy.NewCode:") => {
                let mode = &payload[19..];
                if [&b"off"[..], b"record", b"stop"].contains(&mode) {
                    emu.emu_eng.track_new_code(mode != b"off", mode == b"stop");
                    OK
                } else {
                    b"E01"
                }
            }
            b"qSpeakeasy.NewCode" => return self.reply_result(Some(self.take_new_code(emu))),
            [b'H', operation, thread @ ..] => {
                get_status(b"gc".contains(operation) && [b"0", b"1", &b"-1"[..]].contains(&thread))
            }
            b"H" => b"E01",
            [b'T', ..] => get_status([b"0", b"1", &b"-1"[..]].contains(&rest)),
            b"vCont?" => b"vCont;c;C;s;S;r",
            _ if payload.starts_with(b"vCont;") => return self.handle_resume(emu, &payload[6..]),
            [b'c' | b's' | b'C' | b'S', ..] => {
                // The emulator does not deliver signals, so the server ignores the signal of C and S.
                let address = if b"cs".contains(&kind[0]) {
                    rest
                } else {
                    split_once(rest, b';').map_or(&b""[..], |(_, address)| address)
                };
                if !address.is_empty() {
                    let Some(address) = parse_hex(address) else { return self.reply_result(None) };
                    emu.set_pc(address);
                }
                return Some(ResumeAction { step: b"sS".contains(&kind[0]), ..Default::default() });
            }
            [b'D', ..] => {
                self.reply(OK);
                return Some(ResumeAction { detach: true, ..Default::default() });
            }
            b"k" => {
                // RSP gives no reply to k, but lldb waits for an exit reply, because lldb-server sends one. GDB does not
                // read the reply.
                self.reply(b"X09");
                return Some(ResumeAction { kill: true, ..Default::default() });
            }
            _ if payload.starts_with(b"vKill") => {
                self.reply(OK);
                return Some(ResumeAction { kill: true, ..Default::default() });
            }
            _ => b"",
        };
        self.reply(response);
        None
    }

    fn handle_resume(&self, emu: &mut WindowsEmulator, actions: &[u8]) -> CommandResult {
        if let Some(range) = actions.strip_prefix(b"r") {
            let range = range.split(|byte| *byte == b':').next().and_then(|range| {
                let (begin, end) = split_once(range, b',')?;
                Some((parse_hex(begin)?, parse_hex(end)?)).filter(|(begin, end)| begin <= end)
            });
            let Some((begin, end)) = range else { return self.reply_result(None) };
            if begin == end {
                return Some(ResumeAction { step: true, ..Default::default() });
            }
            self.step_in_range(emu, begin, end);
            return Some(ResumeAction::default());
        }
        let has_action = |kinds: &[u8]| {
            actions
                .split(|byte| *byte == b';')
                .any(|action| action.first().is_some_and(|kind| kinds.contains(kind)))
        };
        let step = has_action(b"sS");
        if !step && !has_action(b"cC") {
            return self.reply_result(None);
        }
        Some(ResumeAction { step, ..Default::default() })
    }

    /// Stop the target when the pc leaves a range. A call of an API leaves it too.
    fn step_in_range(&self, emu: &mut WindowsEmulator, begin: u64, end: u64) {
        if self.target.step_range.replace(Some((begin, end))) == Some((begin, end)) {
            return;
        }
        let mut ranges = vec![CodeRange { begin, end: end - 1, group: 0, is_stop: false }];
        if begin > 0 {
            ranges.insert(0, CodeRange { begin: 0, end: begin - 1, group: 1, is_stop: true });
        }
        ranges.push(CodeRange { begin: end, end: u64::MAX, group: 1, is_stop: true });
        emu.emu_eng.set_code_ranges(ranges);
        self.target.range_conditions.borrow_mut().clear();
    }

    /// Set or remove a breakpoint or a watchpoint. An unknown type gives an empty reply.
    fn change_breakpoint(&self, payload: &[u8]) -> Option<Vec<u8>> {
        let (kind, rest) = split_once(&payload[1..], b',')?;
        let (address, options) = split_once(rest, b',')?;
        let mut options = options.split(|byte| *byte == b';');
        let size = options.next()?;
        let conditions = options.filter(|option| option.starts_with(b"X")).map(parse_condition);
        let conditions = conditions.collect::<Option<Conditions>>()?;
        let (kind, address, size) = (parse_hex(kind)?, parse_hex(address)?, parse_hex(size)?);
        let kind = u32::try_from(kind).ok().filter(|kind| *kind <= ACCESS_WATCHPOINT);
        let is_execution = matches!(kind, Some(SOFTWARE_BREAKPOINT | HARDWARE_BREAKPOINT));
        // For an execution breakpoint, the third field is a kind and not a length. IDA sends kind 0 for a breakpoint that it
        // adds with size 0, and a length for a range breakpoint. Kind 0 stops at one instruction.
        let size = if is_execution { size.max(1) } else { size };
        if size == 0 {
            return None;
        }
        let Some(kind) = kind else { return Some(Vec::new()) };
        self.target.breakpoints.borrow_mut().change(
            kind,
            address,
            size,
            (payload[0] == b'Z').then_some(conditions),
        );
        Some(b"OK".to_vec())
    }

    /// Set the code ranges: `<mode>,<begin>,<size>` for each, with a `;` between them. The mode is `s` for a range whose
    /// entries stop the target, and `r` for one that only records them. The number of a group can follow the mode. The
    /// target enters a range when it comes from another group. A range without a number is a group of its own. A condition
    /// can follow, as in a `Z` packet.
    fn set_code_ranges(&self, emu: &mut WindowsEmulator, text: &[u8]) -> Option<Vec<u8>> {
        let mut ranges: Vec<CodeRange> = Vec::new();
        let mut range_conditions: HashMap<u64, Conditions> = HashMap::new();
        for item in text.split(|byte| *byte == b';').filter(|item| !item.is_empty()) {
            if item.starts_with(b"X") {
                range_conditions.entry(ranges.last()?.begin).or_default().push(parse_condition(item)?);
                continue;
            }
            let (mode, range) = split_once(item, b',')?;
            let (begin, size) = parse_range(range).filter(|(_, size)| *size > 0)?;
            let end = begin.checked_add(size as u64 - 1)?;
            let (kind, group) = mode.split_at_checked(1)?;
            let group = if group.is_empty() { begin } else { parse_hex(group)? };
            ranges.push(CodeRange { begin, end, group, is_stop: kind == b"s" });
        }
        ranges.sort_unstable_by_key(|range| range.begin);
        if ranges.windows(2).any(|pair| pair[1].begin <= pair[0].end) {
            return None;
        }
        emu.emu_eng.set_code_ranges(ranges);
        self.target.range_conditions.replace(range_conditions);
        Some(b"OK".to_vec())
    }

    /// Get the oldest records of new code. The reply starts with `m` if there are more, and with `l` if not.
    fn take_new_code(&self, emu: &mut WindowsEmulator) -> Vec<u8> {
        const MAX_ENTRIES: usize = 1000;
        let mut entries = self.target.new_code.borrow_mut();
        entries.extend(emu.emu_eng.drain_new_code());
        let size = entries.len().min(MAX_ENTRIES);
        let first: Vec<String> = entries.drain(..size).map(|entry| render_entry(&entry)).collect();
        let marker = if entries.is_empty() { 'l' } else { 'm' };
        format!("{marker}{}", first.join(";")).into_bytes()
    }

    // Registers and memory

    fn get_register(&self, index: &[u8]) -> Option<&RegisterInfo> {
        self.target.registers.get(usize::try_from(parse_hex(index)?).ok()?)
    }

    fn read_registers(&self, emu: &WindowsEmulator) -> Option<Vec<u8>> {
        let values = self.target.registers.iter().map(|register| read_register_value(emu, register));
        Some(values.collect::<Option<Vec<_>>>()?.concat())
    }

    fn write_registers(&self, emu: &mut WindowsEmulator, encoded: &[u8]) -> Option<Vec<u8>> {
        let data = decode_hex(encoded)?;
        let mut rest = data.as_slice();
        for register in &self.target.registers {
            let (value, next) = rest.split_at_checked(register.size)?;
            write_register_value(emu, register, value)?;
            rest = next;
        }
        rest.is_empty().then(|| b"OK".to_vec())
    }

    fn read_register(&self, emu: &WindowsEmulator, index: &[u8]) -> Option<Vec<u8>> {
        read_register_value(emu, self.get_register(index)?)
    }

    fn write_register(&self, emu: &mut WindowsEmulator, payload: &[u8]) -> Option<Vec<u8>> {
        let (index, value) = split_once(payload, b'=')?;
        let register = self.get_register(index)?;
        let value = decode_hex(value).filter(|value| value.len() == register.size)?;
        write_register_value(emu, register, &value)?;
        Some(b"OK".to_vec())
    }

    fn read_memory(&self, emu: &mut WindowsEmulator, range: &[u8]) -> Option<Vec<u8>> {
        let (address, size) = parse_range(range).filter(|(_, size)| *size <= PACKET_SIZE / 2)?;
        Some(encode_hex(&emu.mem_read(address, size).ok()?))
    }

    fn read_binary_memory(&self, emu: &mut WindowsEmulator, range: &[u8]) -> Option<Vec<u8>> {
        // The escapes can double the size.
        let (address, size) = parse_range(range).filter(|(_, size)| *size <= PACKET_SIZE / 2)?;
        let data = if size == 0 { Vec::new() } else { emu.mem_read(address, size).ok()? };
        Some([b"b", escape(&data).as_slice()].concat())
    }

    fn write_memory(&self, emu: &mut WindowsEmulator, range: &[u8], data: &[u8]) -> Option<Vec<u8>> {
        let (address, _) = parse_range(range).filter(|(_, size)| *size == data.len())?;
        emu.mem_write(address, data).ok()?;
        Some(b"OK".to_vec())
    }

    // XML and process metadata

    /// Handle `<object>:<operation>:<annex>:<offset>,<length>`. Return `None` for an object that the server does not have.
    fn handle_xfer(&self, emu: &WindowsEmulator, request: &[u8]) -> Option<Vec<u8>> {
        let error = || Some(b"E01".to_vec());
        let parts: Vec<&[u8]> = request.splitn(4, |byte| *byte == b':').collect();
        let [object, operation, annex, position] = parts[..] else { return error() };
        if operation != b"read" {
            return None;
        }
        let position = split_once(position, b',')
            .and_then(|(offset, length)| Some((parse_hex(offset)?, parse_hex(length)?)))
            .filter(|(_, length)| *length != 0);
        let Some((offset, length)) = position else { return error() };
        let data = match object {
            b"features" if annex == b"target.xml" => self.render_target_xml(emu),
            b"libraries" if annex.is_empty() => render_library_xml(emu),
            b"exec-file" => get_executable_path(emu),
            b"threads" if annex.is_empty() => r#"<threads><thread id="1" name="main"/></threads>"#.to_owned(),
            b"memory-map" if annex.is_empty() => render_memory_map_xml(emu),
            _ => return None,
        };
        let offset = usize::try_from(offset).unwrap_or(usize::MAX);
        let Some(data) = data.as_bytes().get(offset..).filter(|data| !data.is_empty()) else {
            return Some(b"l".to_vec());
        };
        // Leave one byte for the marker m or l, and half of the rest, because the escapes can double the size.
        let size = usize::try_from(length).unwrap_or(usize::MAX).min((PACKET_SIZE - 1) / 2).min(data.len());
        let mut response = vec![if size == data.len() { b'l' } else { b'm' }];
        response.extend(&data[..size]);
        Some(response)
    }

    fn render_target_xml(&self, emu: &WindowsEmulator) -> String {
        let architecture = if emu.is_x64() { "i386:x86-64" } else { "i386" };
        let mut core = String::new();
        let mut vectors = String::new();
        for RegisterInfo { name, size, group, .. } in &self.target.registers {
            let attributes = format!(r#"<reg name="{name}" bitsize="{}""#, size * 8);
            match group {
                RegisterGroup::None => core.push_str(&format!("{attributes}/>")),
                RegisterGroup::X87 => {
                    core.push_str(&format!(r#"{attributes} type="i387_ext" group="float"/>"#));
                }
                RegisterGroup::Float => core.push_str(&format!(r#"{attributes} group="float"/>"#)),
                RegisterGroup::Vector => {
                    let kind = if name.starts_with("xmm") { "vec128" } else { "int" };
                    vectors.push_str(&format!(r#"{attributes} type="{kind}" group="vector"/>"#));
                }
            }
        }
        format!(
            "<?xml version=\"1.0\"?><target>\
             <architecture>{architecture}</architecture><osabi>Windows</osabi>\
             <feature name=\"org.gnu.gdb.i386.core\">{core}</feature>\
             <feature name=\"org.gnu.gdb.i386.sse\">{VECTOR_TYPES}{vectors}</feature></target>"
        )
    }

    fn render_stop_reply(&self, emu: &WindowsEmulator, reason: &StopReason) -> Vec<u8> {
        let mut reply = format!("T{:02x}thread:1;", reason.signal);
        // Clients read these registers at each stop, so send them with it.
        for (index, register) in self.target.registers.iter().enumerate() {
            let name = &register.name[1..];
            if ["bp", "sp", "ip"].contains(&name)
                && let Some(value) = read_register_value(emu, register)
            {
                reply.push_str(&format!("{index:02x}:{};", String::from_utf8_lossy(&value)));
            }
        }
        match reason.address {
            _ if ["swbreak", "hwbreak"].contains(&reason.kind) => {
                reply.push_str(&format!("{}:;", reason.kind))
            }
            Some(address) if ["entered", "newcode", "syscall_entry"].contains(&reason.kind) => {
                reply.push_str(&format!("{}:{address:x};", reason.kind));
            }
            Some(_) if let Some(detail) = &reason.detail => {
                reply.push_str(&format!("{}:{detail};", reason.kind));
            }
            Some(address) if is_watch(reason) => reply.push_str(&format!("{}:{address:x};", reason.kind)),
            _ => {}
        }
        // A library change is a flag and not a stop kind. So one stop reply can report it with another stop reason, and one
        // `library` stop can cover a module and the modules that it loads.
        let has_library_change = std::mem::take(&mut lock(&self.connection.stop).has_library_change);
        if has_library_change {
            reply.push_str("library:;");
        }
        reply.into_bytes()
    }
}

/// Parse `X<size>,<bytecode>`.
fn parse_condition(text: &[u8]) -> Option<Vec<u8>> {
    let (size, code) = split_once(&text[1..], b',')?;
    decode_hex(code).filter(|code| parse_hex(size) == Some(code.len() as u64))
}

/// Parse `0`, or `1` with a list of items that each start with `;`. The result is `Some(None)` for `0`.
fn parse_catch<T: std::hash::Hash + Eq>(
    text: &[u8],
    parse: impl Fn(&[u8]) -> Option<T>,
) -> Option<Option<HashSet<T>>> {
    let mut items = text.split(|byte| *byte == b';');
    match items.next()? {
        b"0" => Some(None),
        b"1" => items.map(parse).collect::<Option<_>>().map(Some),
        _ => None,
    }
}

/// Render the address, the previous instruction and the instruction count of an entry.
fn render_entry(entry: &CodeEntry) -> String {
    format!("{:x},{:x},{:x}", entry.address, entry.from.unwrap_or(0), entry.time)
}

/// Render the entries of each code range, in the order of the addresses, with a `;` between the ranges. The entries from
/// one group are the group, the number of entries and the last entry, with a `/` between the groups.
fn render_code_ranges(emu: &WindowsEmulator) -> Vec<u8> {
    let render_group = |entries: &RangeEntries| {
        let source = entries.source.map(|source| format!("{source:x}")).unwrap_or_default();
        format!("{source},{:x},{}", entries.count, render_entry(&entries.last))
    };
    let render = |(_, groups): &(CodeRange, Vec<RangeEntries>)| {
        groups.iter().map(render_group).collect::<Vec<_>>().join("/")
    };
    emu.emu_eng.code_ranges().iter().map(render).collect::<Vec<_>>().join(";").into_bytes()
}

/// Get the value of a register as hex text.
fn read_register_value(emu: &WindowsEmulator, register: &RegisterInfo) -> Option<Vec<u8>> {
    let value = match &register.source {
        RegisterSource::Id(id) => emu.emu_eng.reg_read_wide(*id),
        RegisterSource::Name(name) => emu.emu_eng.read_named(name),
    };
    Some(encode_hex(&value.ok()?.to_le_bytes()[..register.size]))
}

fn write_register_value(emu: &mut WindowsEmulator, register: &RegisterInfo, value: &[u8]) -> Option<()> {
    let mut bytes = [0; 16];
    bytes[..value.len()].copy_from_slice(value);
    let value = u128::from_le_bytes(bytes);
    match &register.source {
        RegisterSource::Id(id) => emu.emu_eng.reg_write_wide(*id, value).ok(),
        RegisterSource::Name(name) => emu.emu_eng.write_named(name, value).ok(),
    }
}

fn render_library_xml(emu: &WindowsEmulator) -> String {
    let mut lines = vec![r#"<library-list version="1.0">"#.to_owned()];
    for module in &emu.modules {
        let module = module.borrow();
        if !module.emu_path.is_empty() {
            let path = escape_xml(&module.emu_path);
            let address = module.base.wrapping_add(0x1000);
            lines.push(format!(r#"<library name="{path}"><segment address="0x{address:x}"/></library>"#));
        }
    }
    lines.push("</library-list>".to_owned());
    lines.join("\n")
}

fn render_memory_map_xml(emu: &WindowsEmulator) -> String {
    let mut xml = "<memory-map>".to_owned();
    for region in emu.get_mem_regions() {
        // The memory map DTD of GDB has no permissions attribute. IDA shows RAM as RWX and ROM as RX, so a writable region is
        // RAM and the other regions are ROM.
        let kind = if region.perms & PERM_MEM_WRITE != 0 { "ram" } else { "rom" };
        let length = u128::from(region.end - region.begin) + 1;
        xml.push_str(&format!(
            r#"<memory type="{kind}" start="0x{:x}" length="0x{length:x}"/>"#,
            region.begin
        ));
    }
    xml.push_str("</memory-map>");
    xml
}

fn get_executable_path(emu: &WindowsEmulator) -> String {
    let start = emu.curr_run.as_ref().and_then(|run| run.borrow().start_addr);
    let module =
        start.and_then(|start| emu.get_mod_from_addr(start)).or_else(|| emu.modules.first().cloned());
    module.map(|module| module.borrow().emu_path.clone()).unwrap_or_default()
}

fn get_teb_address(emu: &WindowsEmulator) -> u64 {
    let thread = emu.curr_thread.as_ref().map(|thread| thread.borrow());
    thread.and_then(|thread| Some(thread.teb.as_ref()?.address)).unwrap_or(0)
}

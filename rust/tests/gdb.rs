//! Sessions of a GDB client with an emulation that runs in a thread of the test process.
use std::{
    io::{Read, Write},
    net::{TcpListener, TcpStream},
    sync::{
        atomic::{AtomicU16, Ordering},
        mpsc,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

use common::{decode_hex, get_config};
use speakeasy::{
    report::RunReport,
    speakeasy::{DEFAULT_STACK_COMMIT, Speakeasy, SpeakeasyOptions},
    windows::winemu::ExitEvent,
};

mod common;

const EIP: usize = 8;
const ESP: usize = 4;
const EAX: usize = 0;

/// Get a port that no other test gets. The ports are below the range that the system gives to connections.
fn find_free_port() -> u16 {
    static NEXT: AtomicU16 = AtomicU16::new(20000);
    loop {
        let port = NEXT.fetch_add(1, Ordering::Relaxed);
        if TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
}

struct Client(TcpStream);

impl Client {
    fn connect(port: u16) -> Self {
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            match TcpStream::connect(("127.0.0.1", port)) {
                Ok(stream) => {
                    stream.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
                    return Self(stream);
                }
                Err(error) => assert!(Instant::now() < deadline, "{error}"),
            }
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn read_byte(&mut self) -> u8 {
        let mut byte = [0];
        self.0.read_exact(&mut byte).expect("the server closed the connection");
        byte[0]
    }

    fn receive(&mut self) -> String {
        while self.read_byte() != b'$' {}
        let mut data: Vec<u8> = Vec::new();
        loop {
            match self.read_byte() {
                b'#' => break,
                b'*' => {
                    let last = *data.last().unwrap();
                    let count = usize::from(self.read_byte()) - 29;
                    data.extend(std::iter::repeat_n(last, count));
                }
                byte => data.push(byte),
            }
        }
        self.read_byte();
        self.read_byte();
        self.0.write_all(b"+").unwrap();
        String::from_utf8(data).unwrap()
    }

    fn send(&mut self, packet: &str) {
        let checksum = packet.bytes().fold(0u8, u8::wrapping_add);
        self.0.write_all(format!("${packet}#{checksum:02x}").as_bytes()).unwrap();
    }

    fn query(&mut self, packet: &str) -> String {
        self.send(packet);
        self.receive()
    }

    fn interrupt(&mut self) -> String {
        self.0.write_all(b"\x03").unwrap();
        self.receive()
    }

    /// Get the registers eax to eip, in the order of GDB.
    fn read_registers(&mut self) -> Vec<u32> {
        let data = decode_hex(&self.query("g")[..128]);
        data.chunks(4).map(|value| u32::from_le_bytes(value.try_into().unwrap())).collect()
    }

    fn read_register(&mut self, index: usize) -> u64 {
        self.read_registers()[index].into()
    }

    #[track_caller]
    fn insert(&mut self, packet: &str) {
        assert_eq!(self.query(packet), "OK", "{packet}");
    }

    /// Send a packet that resumes the target, and check the start of the stop reply and one of its fields. A stop for a
    /// new library is not a result.
    #[track_caller]
    fn resume(&mut self, packet: &str, signal: &str, field: &str) -> String {
        let mut stop = self.query(packet);
        while stop.contains("library:;") {
            stop = self.query(packet);
        }
        assert!(stop.starts_with(signal) && stop.contains(field), "{packet}: {stop}");
        stop
    }
}

/// An emulation that waits for a GDB client on its first run.
struct Target {
    client: Client,
    /// The addresses that the setup function returned.
    addresses: Vec<u64>,
    exit_event: ExitEvent,
    thread: Option<JoinHandle<Vec<RunReport>>>,
}

impl Target {
    /// Make a `Speakeasy` object in a new thread. `setup` loads the shellcode, returns its address first, and the thread
    /// then runs it.
    fn start(
        limits: &'static [(&'static str, f64)],
        setup: impl FnOnce(&mut Speakeasy) -> Vec<u64> + Send + 'static,
    ) -> Self {
        let port = find_free_port();
        let exit_event = ExitEvent::default();
        let event = exit_event.clone();
        let (sender, receiver) = mpsc::channel();
        let thread = thread::Builder::new()
            .stack_size(16 << 20)
            .spawn(move || {
                let options = SpeakeasyOptions {
                    config: get_config(limits),
                    gdb_port: Some(port),
                    exit_event: Some(event),
                    ..Default::default()
                };
                let mut se = Speakeasy::new(options).unwrap();
                let addresses = setup(&mut se);
                let address = addresses[0];
                sender.send(addresses).unwrap();
                se.run_shellcode(address, DEFAULT_STACK_COMMIT, 0).unwrap();
                se.get_report().unwrap().runs
            })
            .unwrap();
        let addresses = receiver.recv().expect("the setup failed");
        let mut client = Client::connect(port);
        assert!(client.query("?").starts_with("T05"));
        Self { client, addresses, exit_event, thread: Some(thread) }
    }

    /// Run x86 code, with its placeholders 0x11111111 and 0x22222222 replaced by address + 0x40 and a scratch page.
    fn start_code(code: &str) -> Self {
        let code = decode_hex(code);
        Self::start(&[], move |se| {
            let address = se.load_shellcode(None, "x86", Some(vec![0x90; 0x100]), None).unwrap();
            let scratch = se.mem_alloc(0x1000, None, None).unwrap();
            let mut data = code;
            for (marker, value) in [(0x1111_1111u32, address + 0x40), (0x2222_2222, scratch)] {
                while let Some(offset) = data.windows(4).position(|window| window == marker.to_le_bytes()) {
                    data[offset..offset + 4].copy_from_slice(&(value as u32).to_le_bytes());
                }
            }
            se.mem_write(address, &data).unwrap();
            vec![address, scratch]
        })
    }

    /// Continue to the last stop and to the exit of the target.
    #[track_caller]
    fn finish(mut self) -> Vec<RunReport> {
        self.client.resume("c", "T05", "");
        assert_eq!(self.client.query("c"), "W00");
        self.wait()
    }

    fn wait(mut self) -> Vec<RunReport> {
        self.thread.take().unwrap().join().unwrap()
    }
}

impl Drop for Target {
    fn drop(&mut self) {
        self.exit_event.set();
        self.client.0.shutdown(std::net::Shutdown::Both).ok();
    }
}

fn get_error_types(runs: &[RunReport]) -> Vec<Option<&str>> {
    runs.iter().map(|run| run.error.as_ref().map(|error| error.r#type.as_str())).collect()
}

#[test]
fn a_breakpoint_stops_before_its_instruction_and_the_run_then_completes() {
    for (kind, field) in [("Z0", "swbreak:;"), ("Z1", "hwbreak:;")] {
        // A size of 0 stops at one instruction, as IDA uses it.
        for size in [0, 1] {
            // mov eax, 42; nop; ret
            let mut target = Target::start_code("b82a00000090c3");
            let nop = target.addresses[0] + 5;
            target.client.insert(&format!("{kind},{nop:x},{size}"));
            target.client.resume("c", "T05", field);
            assert_eq!(target.client.read_register(EIP), nop);
            assert_eq!(target.client.read_register(EAX), 42);
            target.client.insert(&format!("{},{nop:x},{size}", kind.replace('Z', "z")));
            let runs = target.finish();
            assert_eq!(get_error_types(&runs), [None]);
            assert_eq!(runs[0].return_value, Some(42));
        }
    }
}

#[test]
fn a_write_watchpoint_stops_after_the_write() {
    for resume in ["c", "s"] {
        // inc dword [scratch]; mov eax, 42; ret
        let mut target = Target::start_code("ff0522222222b82a000000c3");
        let [address, scratch] = target.addresses[..] else { unreachable!() };
        target.client.insert(&format!("Z2,{scratch:x},4"));
        target.client.resume(resume, "T05", &format!("watch:{scratch:x};"));
        assert_eq!(target.client.read_register(EIP), address + 6);
        target.client.insert(&format!("z2,{scratch:x},4"));
        let ret = address + 11;
        target.client.insert(&format!("Z0,{ret:x},1"));
        target.client.resume("c", "T05", "swbreak:;");
        assert_eq!(target.client.read_register(EIP), ret);
        assert_eq!(target.client.query(&format!("m{scratch:x},4")), "01000000");
        target.finish();
    }
}

#[test]
fn a_watch_stop_gives_the_start_of_the_watched_range() {
    // mov [scratch], eax; ret
    let mut target = Target::start_code("a322222222c3");
    let watched = target.addresses[1] + 2;
    target.client.insert(&format!("Z2,{watched:x},4"));
    target.client.resume("c", "T05", &format!("watch:{watched:x};"));
}

#[test]
fn a_stop_that_the_client_adds_after_the_code_ran_works() {
    for (insert, field) in [("Z0", "swbreak:;"), ("Z2", "watch:")] {
        // mov ecx, 0x10000000; loop: mov [scratch], ecx; dec ecx; jnz loop; ret
        let mut target = Target::start_code("b900000010890d222222224975f7c3");
        let [address, scratch] = target.addresses[..] else { unreachable!() };
        target.client.send("c");
        thread::sleep(Duration::from_millis(200));
        assert!(target.client.interrupt().starts_with("T02"));
        let location = if insert == "Z0" { format!("{:x},1", address + 5) } else { format!("{scratch:x},4") };
        target.client.insert(&format!("{insert},{location}"));
        target.client.resume("c", "T05", field);
    }
}

#[test]
fn an_interrupt_directly_after_a_resume_stops_the_target() {
    // jmp $
    let mut target = Target::start_code("ebfe");
    for _ in 0..50 {
        target.client.0.write_all(b"$c#63\x03").unwrap();
        assert!(target.client.receive().starts_with("T02"));
    }
}

#[test]
fn a_stop_reply_gives_the_pc_and_the_stack_pointer() {
    // push eax; nop; ret
    let mut target = Target::start_code("5090c3");
    let nop = target.addresses[0] + 1;
    let esp = target.client.read_register(ESP) - 4;
    target.client.insert(&format!("Z0,{nop:x},1"));
    let stop = target.client.resume("c", "T05", "swbreak:;");
    for (index, value) in [(ESP, esp), (EIP, nop)] {
        let value = (value as u32).swap_bytes();
        assert!(stop.contains(&format!(";{index:02x}:{value:08x};")), "{stop}");
    }
}

#[test]
fn a_binary_read_gives_the_escaped_bytes_of_the_memory() {
    // jmp $ and the four bytes that a packet must escape
    let mut target = Target::start_code("ebfe23247d2a41");
    let address = target.addresses[0] + 2;
    target.client.0.write_all(format!("$x{address:x},5#00").as_bytes()).unwrap();
    assert_eq!(target.client.read_byte(), b'-');
    target.client.send(&format!("x{address:x},5"));
    let mut reply = Vec::new();
    while !reply.ends_with(b"A#") {
        reply.push(target.client.read_byte());
    }
    assert_eq!(reply, b"+$b}\x03}\x04}]}\x0aA#");
}

#[test]
fn a_fault_stops_at_its_instruction_and_ends_the_target() {
    let cases = [
        ("a110000000c3", 0, "invalid_read"),
        ("a310000000c3", 0, "invalid_write"),
        // mov ecx, 7; int 0x29
        ("b907000000cd29c3", 7, "unhandled_interrupt"),
        // nop; hlt
        ("90f490c3", 1, "privileged_instruction"),
    ];
    for (code, offset, error) in cases {
        for resume in ["c", "C0b", "S0b", "vCont;C0b:1", "vCont;S0b:1"] {
            let mut target = Target::start_code(code);
            target.client.resume("c", "T0b", "");
            assert_eq!(target.client.read_register(EIP), target.addresses[0] + offset, "{code}");
            assert_eq!(target.client.query(resume), "X0b", "{code} {resume}");
            assert_eq!(get_error_types(&target.wait()), [Some(error)]);
        }
    }
}

#[test]
fn a_jump_to_unmapped_or_not_executable_memory_stops_at_the_target_of_the_jump() {
    // mov eax, 0x10; jmp eax
    let mut target = Target::start_code("b810000000ffe0");
    target.client.resume("c", "T0b", "");
    assert_eq!(target.client.read_register(EIP), 0x10);

    // mov eax, esp; jmp eax
    let mut target = Target::start_code("89e0ffe0");
    let esp = target.client.read_register(ESP);
    target.client.resume("c", "T0b", "");
    assert_eq!(target.client.read_register(EIP), esp);
    assert_eq!(target.client.query("c"), "X0b");
    assert_eq!(get_error_types(&target.wait()), [Some("invalid_protect_fetch")]);
}

#[test]
fn a_target_that_gets_the_signal_of_a_fault_runs_as_without_a_debugger() {
    // mov dword [esp - 0x100], 0xc3402ab0; lea eax, [esp - 0x100]; jmp eax; and on the stack: mov al, 0x2a; inc eax; ret
    let mut target = Target::start_code("c7842400ffffffb02a40c38d842400ffffffffe0");
    target.client.insert("QPassSignals:b;e");
    let runs = target.finish();
    assert_eq!(get_error_types(&runs), [None]);
    assert_eq!(runs[0].return_value.map(|value| value & 0xFF), Some(0x2B));

    // mov eax, [0]: the target stops only at its end.
    let mut target = Target::start_code("a100000000");
    target.client.insert("QPassSignals:b");
    target.client.resume("c", "T0b", "");
    assert_eq!(target.client.query("c"), "X0b");
    assert_eq!(get_error_types(&target.wait()), [Some("invalid_read")]);
}

#[test]
fn a_fault_that_a_handler_declines_stops_once() {
    for (fault, offset) in [("a100000000", 0x13), ("31c9f7f1", 0x15)] {
        // push handler; push fs:[0]; mov fs:[0], esp; fault; ret
        let mut code = format!("681111111164ff350000000064892500000000{fault}c3");
        while code.len() < 0x80 {
            code += "90";
        }
        // The handler at 0x40: mov eax, ExceptionContinueSearch; ret
        code += "b801000000c3";
        let mut target = Target::start_code(&code);
        let pc = target.addresses[0] + offset;
        target.client.resume("c", "T0b", "");
        assert_eq!(target.client.read_register(EIP), pc);
        assert_eq!(target.client.query("c"), "X0b");
        let runs = target.wait();
        assert_eq!(runs.len(), 1);
        assert_eq!(runs[0].error.as_ref().unwrap().pc, Some(pc));
        assert_eq!(runs[0].events.len(), 1);
    }
}

#[test]
fn a_step_past_the_last_instruction_gives_the_last_stop() {
    let mut target = Target::start_code("c3");
    target.client.resume("s", "T05", "");
    assert_eq!(target.client.query("s"), "W00");
    assert_eq!(get_error_types(&target.wait()), [None]);
}

#[test]
fn a_step_over_a_store_into_the_code_page_runs_the_new_code() {
    // mov eax, address + 0x40; mov byte [eax + 1], 2; nop...; at 0x40: mov al, 1; ret
    let mut target = Target::start_code(&format!("b811111111c6400102{}b001c3", "90".repeat(0x40 - 9)));
    target.client.resume("s", "T05", "");
    target.client.resume("s", "T05", "");
    assert_eq!(target.client.read_register(EIP), target.addresses[0] + 9);
    let runs = target.finish();
    assert_eq!(runs[0].return_value.map(|value| value & 0xFF), Some(2));
}

#[test]
fn a_client_can_leave_a_running_target() {
    // mov ecx, 0x100000; loop $; ret
    let mut target = Target::start_code("b900001000e2fec3");
    let ret = target.addresses[0] + 7;
    target.client.insert(&format!("Z0,{ret:x},1"));
    target.client.send("c");
    target.client.0.shutdown(std::net::Shutdown::Both).unwrap();
    assert_eq!(get_error_types(&target.wait()), [None]);
}

#[test]
fn detach_lets_the_target_run_and_kill_ends_it() {
    let mut target = Target::start_code("b82a000000c3");
    assert_eq!(target.client.query("D"), "OK");
    let runs = target.wait();
    assert_eq!(runs[0].return_value, Some(42));

    // jmp $
    let mut target = Target::start_code("ebfe");
    target.client.send("k");
    assert_eq!(target.client.read_byte(), b'+');
    target.wait();
}

#[test]
fn a_breakpoint_does_not_change_the_instruction_limit() {
    let mut target = Target::start(&[("instructions", 6.0)], |se| {
        // loop: nop; nop; nop; nop; jmp loop
        vec![se.load_shellcode(None, "x86", Some(decode_hex("90909090ebfa")), None).unwrap()]
    });
    let address = target.addresses[0];
    target.client.insert(&format!("Z0,{:x},1", address + 2));
    target.client.resume("c", "T05", "swbreak:;");
    assert_eq!(target.client.read_register(EIP), address + 2);
    let stop = target.client.resume("c", "T05", "");
    assert!(!stop.contains("swbreak"), "{stop}");
    assert_eq!(target.client.read_register(EIP), address + 1);
}

#[test]
fn the_total_time_limit_ends_the_target_after_the_last_stop() {
    for (resume, reply) in [("c", "W00"), ("D", "OK")] {
        let mut target = Target::start(&[("per_run_time", 0.0), ("total_time", 0.2)], |se| {
            vec![se.load_shellcode(None, "x86", Some(decode_hex("ebfe")), None).unwrap()]
        });
        target.client.resume("c", "T05", "");
        assert_eq!(target.client.read_register(EIP), target.addresses[0]);
        assert_eq!(target.client.query(resume), reply);
        assert_eq!(get_error_types(&target.wait()), [Some("total_time_limit")]);
    }
}

#[test]
fn a_new_pc_at_the_end_of_the_run_continues_the_run() {
    let mut target = Target::start(&[], |se| {
        let address = se.load_shellcode(None, "x86", Some(vec![0x90; 0x20]), None).unwrap();
        let scratch = se.mem_alloc(0x1000, None, None).unwrap();
        // ret; at 0x10: mov byte [scratch], 1; sub esp, 4; ret
        let mut code = vec![0xC3];
        code.resize(16, 0x90);
        code.extend([0xC6, 0x05]);
        code.extend((scratch as u32).to_le_bytes());
        code.extend([1, 0x83, 0xEC, 4, 0xC3]);
        se.mem_write(address, &code).unwrap();
        vec![address, scratch]
    });
    let [address, scratch] = target.addresses[..] else { unreachable!() };
    let esp = target.client.read_register(ESP);
    target.client.insert(&format!("Z3,{esp:x},4"));
    target.client.resume("c", "T05", &format!("rwatch:{esp:x}"));
    target.client.insert(&format!("z3,{esp:x},4"));
    target.client.insert(&format!("P8={:08x}", ((address + 0x10) as u32).swap_bytes()));
    target.client.insert(&format!("Z0,{:x},1", address + 0x1A));
    target.client.resume("c", "T05", "swbreak:;");
    assert_eq!(target.client.query(&format!("m{scratch:x},1")), "01");
    assert_eq!(get_error_types(&target.finish()), [None]);
}

/// Load x86 code that calls GetTickCount and returns its value. A hook of the API returns 0x13579.
fn load_api_caller(se: &mut Speakeasy) -> Vec<u64> {
    let address = se.load_shellcode(None, "x86", Some(vec![0x90; 0x40]), None).unwrap();
    let entry = se.emu().unwrap().get_proc("kernel32", &"GetTickCount".into()).unwrap();
    se.add_api_hook(|_, _, _, _| Ok(Some(0x13579)), "kernel32", "GetTickCount", 0, None);
    // mov eax, entry; call eax; ret
    let mut code = vec![0xB8];
    code.extend((entry as u32).to_le_bytes());
    code.extend([0xFF, 0xD0, 0xC3]);
    se.mem_write(address, &code).unwrap();
    vec![address, entry]
}

#[test]
fn steps_from_the_entry_of_an_api_call_the_api_once() {
    let mut target = Target::start(&[], load_api_caller);
    let [address, entry] = target.addresses[..] else { unreachable!() };
    let esp = target.client.read_register(ESP);
    target.client.insert(&format!("Z0,{entry:x},1"));
    target.client.resume("c", "T05", "swbreak:;");
    assert_eq!(target.client.read_register(EIP), entry);
    for _ in 0..5 {
        target.client.resume("s", "T05", "");
    }
    let registers = target.client.read_registers();
    assert_eq!((registers[EIP], registers[ESP], registers[EAX]), (address as u32 + 7, esp as u32, 0x13579));
    let runs = target.finish();
    assert_eq!((runs[0].api_call_count, runs[0].return_value), (1, Some(0x13579)));
}

#[test]
fn a_patch_of_an_api_entry_replaces_the_api() {
    let mut target = Target::start(&[], load_api_caller);
    // mov eax, 42; ret
    let packet = format!("M{:x},6:b82a000000c3", target.addresses[1]);
    target.client.insert(&packet);
    let runs = target.finish();
    assert_eq!((runs[0].api_call_count, runs[0].return_value), (0, Some(42)));
}

#[test]
fn a_conditional_breakpoint_stops_only_when_its_condition_is_true() {
    // mov ecx, 0x1000; loop: dec ecx; jnz loop; ret
    let code = "b9001000004975fdc3";
    let mut target = Target::start_code(code);
    let dec = target.addresses[0] + 5;
    target.client.insert(&format!("Z0,{dec:x},1;Xa,26000124000001231327"));
    target.client.resume("c", "T05", "swbreak:;");
    assert_eq!(target.client.read_register(1), 0x123);
    // The new condition replaces the old one.
    target.client.insert(&format!("Z0,{dec:x},1;X7,26000122051327"));
    target.client.resume("c", "T05", "swbreak:;");
    assert_eq!(target.client.read_register(1), 5);
    let runs = target.finish();
    assert_eq!(get_error_types(&runs), [None]);
}

#[test]
fn a_code_range_stops_at_each_entry_from_another_range() {
    // mov ecx, 3; loop: call f; dec ecx; jnz loop; ret; at 0x40, f: nop; call $+5; pop eax; ret
    let mut code = "b903000000e8360000004975f8c3".to_owned();
    while code.len() < 0x80 {
        code += "90";
    }
    code += "90e80000000058c3";
    let mut target = Target::start_code(&code);
    let address = target.addresses[0];
    let function = address + 0x40;
    target.client.insert(&format!("QSpeakeasy.CodeRanges:r,{address:x},40;s,{function:x},40"));
    for _ in 0..3 {
        target.client.resume("c", "T05", &format!("entered:{function:x};"));
        assert_eq!(target.client.read_register(EIP), function);
    }
    let reply = target.client.query("qSpeakeasy.CodeRanges");
    let entries: Vec<Vec<&str>> = reply.split([';', '/']).map(|entry| entry.split(',').collect()).collect();
    let [start, returns, calls] = &entries[..] else { panic!("{reply}") };
    // Without a number, the group of a range is its address. The start of the run has no group.
    assert_eq!(start[..3], ["", "1", &format!("{address:x}")]);
    let ret = format!("{:x}", function + 7);
    assert_eq!(returns[..4], [&format!("{function:x}"), "2", &format!("{:x}", address + 10), &ret]);
    assert_eq!(calls[..3], [&format!("{address:x}"), "3", &format!("{function:x}")]);
    target.finish();
}

#[test]
fn changed_code_stops_before_it_runs() {
    // Three times: write the first byte of f, and call f. The bytes are inc eax, inc eax and dec eax.
    let write = |value: &str| format!("c60511111111{value}");
    let mut code = format!("{}e834000000{}e828000000{}e81c000000c3", write("40"), write("40"), write("48"));
    while code.len() < 0x80 {
        code += "90";
    }
    code += "90c3";
    let mut target = Target::start_code(&code);
    let function = target.addresses[0] + 0x40;
    target.client.insert("QSpeakeasy.NewCode:stop");
    // The second write does not change the code, so there are two stops.
    for eax in [0u32, 2] {
        target.client.resume("c", "T05", &format!("newcode:{function:x};"));
        assert_eq!(target.client.read_register(EIP), function);
        assert_eq!(target.client.read_registers()[EAX], eax);
    }
    let reply = target.client.query("qSpeakeasy.NewCode");
    assert_eq!(reply.matches(&format!("{function:x},")).count(), 2, "{reply}");
    let runs = target.finish();
    assert_eq!(runs[0].return_value, Some(1));
}

#[test]
fn a_client_can_run_or_replace_an_api_that_it_catches() {
    let mut target = Target::start(&[], load_api_caller);
    let entry = target.addresses[1];
    target.client.insert("QSpeakeasy.CatchApi:1;kernel32.gettickcount");
    target.client.resume("c", "T05", "api:kernel32.GetTickCount,");
    assert_eq!(target.client.read_register(EIP), entry);
    let runs = target.finish();
    assert_eq!((runs[0].api_call_count, runs[0].return_value), (1, Some(0x13579)));

    let mut target = Target::start(&[], load_api_caller);
    let address = target.addresses[0];
    target.client.insert("QSpeakeasy.CatchApi:1");
    target.client.resume("c", "T05", "api:kernel32.GetTickCount,");
    let esp = target.client.read_register(ESP) as u32;
    for (register, value) in [(EAX, 42), (ESP, esp + 4), (EIP, address as u32 + 7)] {
        target.client.insert(&format!("P{register:x}={:08x}", value.swap_bytes()));
    }
    let runs = target.finish();
    assert_eq!((runs[0].api_call_count, runs[0].return_value), (0, Some(42)));
}

#[test]
fn a_range_step_stops_when_the_pc_leaves_the_range() {
    // call f; ret; at 0x40, f: nop; ret
    let mut code = "e83b000000c3".to_owned();
    while code.len() < 0x80 {
        code += "90";
    }
    code += "90c3";
    let mut target = Target::start_code(&code);
    let address = target.addresses[0];
    let [main, function] =
        [address, address + 0x40].map(|begin| format!("vCont;r{begin:x},{:x}:1", begin + 0x40));
    for (resume, pc) in [(main, address + 0x40), (function, address + 5)] {
        target.client.resume(&resume, "T05", "");
        assert_eq!(target.client.read_register(EIP), pc);
    }
    target.finish();
}

#[test]
fn a_range_step_stops_once_at_an_api_and_then_runs_it() {
    let mut target = Target::start(&[], load_api_caller);
    let [address, entry] = target.addresses[..] else { unreachable!() };
    let resume = format!("vCont;r{address:x},{:x}", address + 0x40);
    target.client.resume(&resume, "T05", "");
    assert_eq!(target.client.read_register(EIP), entry);
    let ret = address + 7;
    target.client.insert(&format!("Z1,{ret:x},1"));
    target.client.resume(&resume, "T05", "hwbreak:;");
    assert_eq!((target.client.read_register(EIP), target.client.read_registers()[EAX]), (ret, 0x13579));
    target.finish();
}

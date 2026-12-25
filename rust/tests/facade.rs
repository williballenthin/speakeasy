//! The hooks and the errors of the `Speakeasy` object.
use std::{
    cell::{Cell, RefCell},
    rc::Rc,
};

use common::{decode_hex, get_config, get_config_value};
use serde_json::{Value, json};
use speakeasy::{
    common::{HookId, PERM_MEM_NONE},
    config::SpeakeasyConfig,
    memmgr::MapOptions,
    profiler_events::AnyEvent,
    report::{Report, RunReport},
    speakeasy::{DEFAULT_STACK_COMMIT, Speakeasy, SpeakeasyOptions},
    windows::{
        fileman::FileManager,
        netman::NetworkManager,
        winemu::{ExitEvent, WindowsEmulator},
    },
};

mod common;
#[allow(dead_code)]
#[path = "common/fixtures.rs"]
mod fixtures;

type Calls = Rc<RefCell<Vec<(u64, u64)>>>;

fn make_speakeasy(limits: &[(&str, f64)]) -> Speakeasy {
    Speakeasy::new(SpeakeasyOptions { config: get_config(limits), ..Default::default() }).unwrap()
}

fn run_code(se: &mut Speakeasy, address: u64, code: &[u8]) {
    se.mem_write(address, code).unwrap();
    se.run_shellcode(address, DEFAULT_STACK_COMMIT, 0).unwrap();
}

/// Get code that calls GetTickCount and returns.
fn get_tick_count_code(se: &mut Speakeasy) -> Vec<u8> {
    let entry = se.emu().unwrap().get_proc("kernel32", &"GetTickCount".into()).unwrap() as u32;
    [&[0xB8], &entry.to_le_bytes()[..], &[0xFF, 0xD0, 0xC3]].concat()
}

type AddHook = fn(&mut Speakeasy, Calls) -> HookId;

const HOOKS: [(&str, AddHook, &str); 9] = [
    (
        "api",
        |se, calls| {
            se.add_api_hook(
                move |_, _, _, _| {
                    calls.borrow_mut().push((0, 0));
                    Ok(Some(0))
                },
                "kernel32",
                "GetTickCount",
                0,
                None,
            )
        },
        "",
    ),
    (
        "code",
        |se, calls| {
            se.add_code_hook(
                move |_, address, size| {
                    calls.borrow_mut().push((address, size.into()));
                    Ok(())
                },
                1,
                0,
            )
        },
        "c3",
    ),
    (
        "mem_read",
        |se, calls| {
            se.add_mem_read_hook(
                move |_, _, address, size, _| {
                    calls.borrow_mut().push((address, size.into()));
                    Ok(true)
                },
                1,
                0,
            )
        },
        "c3",
    ),
    (
        "mem_write",
        |se, calls| {
            se.add_mem_write_hook(
                move |_, _, address, size, _| {
                    calls.borrow_mut().push((address, size.into()));
                    Ok(true)
                },
                1,
                0,
            )
        },
        "5058c3",
    ),
    (
        "mem_invalid",
        |se, calls| {
            se.add_mem_invalid_hook(move |_, _, address, size, _| {
                calls.borrow_mut().push((address, size.into()));
                Ok(true)
            })
        },
        "a100000000c3",
    ),
    (
        "interrupt",
        |se, calls| {
            se.add_interrupt_hook(move |_, number| {
                calls.borrow_mut().push((number.into(), 0));
                Ok(false)
            })
        },
        "ccc3",
    ),
    (
        "invalid_instruction",
        |se, calls| {
            se.add_invalid_instruction_hook(move |emu| {
                calls.borrow_mut().push((emu.get_pc(), 0));
                Ok(false)
            })
        },
        "0f0bc3",
    ),
    (
        "in_instruction",
        |se, calls| {
            se.add_in_instruction_hook(
                move |_, port, size| {
                    calls.borrow_mut().push((port.into(), size.into()));
                    Ok(0)
                },
                1,
                0,
            )
        },
        "ba58560000edc3",
    ),
    (
        "syscall_instruction",
        |se, calls| {
            se.add_syscall_instruction_hook(
                move |emu| {
                    calls.borrow_mut().push((emu.get_pc(), 0));
                    Ok(())
                },
                1,
                0,
            )
        },
        "0f34c3",
    ),
];

#[test]
fn a_hook_fires_until_it_is_removed_or_disabled() {
    for (kind, add_hook, code) in HOOKS {
        for is_before_load in [true, false] {
            let [kept, removed, disabled] = [Calls::default(), Calls::default(), Calls::default()];
            let mut se = make_speakeasy(&[]);
            let add_hooks = |se: &mut Speakeasy| {
                // An IN hook takes the instruction, so the hook that stays comes last.
                let hook = add_hook(se, removed.clone());
                let other = add_hook(se, disabled.clone());
                add_hook(se, kept.clone());
                se.remove_hook(hook).unwrap();
                se.enable_hook(other, false).unwrap();
                assert!(se.remove_hook(hook).is_err());
            };
            if is_before_load {
                add_hooks(&mut se);
            }
            let address = se.load_shellcode(None, "x86", Some(vec![0; 0x1000]), None).unwrap();
            if !is_before_load {
                add_hooks(&mut se);
            }
            let code = if code.is_empty() { get_tick_count_code(&mut se) } else { decode_hex(code) };
            run_code(&mut se, address, &code);
            assert!(!kept.borrow().is_empty(), "{kind}");
            assert!(removed.borrow().is_empty(), "{kind}");
            assert!(disabled.borrow().is_empty(), "{kind}");
        }
    }
}

#[test]
fn an_in_instruction_gets_the_value_of_the_hook_that_covers_it() {
    let mut se = make_speakeasy(&[]);
    let address = se.load_shellcode(None, "x86", Some(vec![0; 0x1000]), None).unwrap();
    let ret = address + 6;
    let calls = Calls::default();
    se.add_in_instruction_hook(|_, _, _| panic!("the hook does not cover the instruction"), ret, ret);
    let seen = calls.clone();
    se.add_in_instruction_hook(
        move |_, port, size| {
            seen.borrow_mut().push((port.into(), size.into()));
            Ok(0x564D_5868)
        },
        1,
        0,
    );
    run_code(&mut se, address, &decode_hex("ba58560000edc3"));
    assert_eq!(*calls.borrow(), [(0x5658, 4)]);
    assert_eq!(se.get_report().unwrap().runs[0].return_value, Some(0x564D_5868));
}

#[test]
fn a_syscall_hook_fires_only_in_its_range() {
    for (arch, instruction) in [("x64", "0f05"), ("x86", "0f34")] {
        let mut se = make_speakeasy(&[]);
        let base = se.load_shellcode(None, arch, Some(vec![0; 0x1000]), None).unwrap();
        let address = base + 4;
        let calls = Calls::default();
        let seen = calls.clone();
        se.add_syscall_instruction_hook(
            move |emu| {
                seen.borrow_mut().push((emu.get_pc(), 0));
                Ok(())
            },
            address,
            address,
        );
        se.add_syscall_instruction_hook(
            |_| panic!("the hook does not cover the instruction"),
            base,
            address - 1,
        );
        run_code(&mut se, base, &decode_hex(&format!("90909090{instruction}c3")));
        assert_eq!(*calls.borrow(), [(address, 0)]);
    }
}

#[test]
fn the_exit_event_ends_a_run_as_a_timeout() {
    let exit_event = ExitEvent::default();
    let config = get_config(&[("api_calls", 10_000_000.0)]);
    let options = SpeakeasyOptions { config, exit_event: Some(exit_event.clone()), ..Default::default() };
    let mut se = Speakeasy::new(options).unwrap();
    let address = se.load_shellcode(None, "x86", Some(vec![0; 0x100]), None).unwrap();
    let mut count = 0;
    se.add_api_hook(
        move |_, _, _, _| {
            count += 1;
            if count == 100 {
                exit_event.set();
            }
            Ok(Some(count))
        },
        "kernel32",
        "GetTickCount",
        0,
        None,
    );
    let mut code = get_tick_count_code(&mut se);
    // jmp to the start in place of ret
    code.pop();
    code.extend([0xEB, 0xF7]);
    run_code(&mut se, address, &code);
    let report = se.get_report().unwrap();
    assert_eq!(report.runs.len(), 1);
    assert_eq!(report.runs[0].error.as_ref().unwrap().r#type.as_str(), "per_run_time_limit");
}

#[test]
fn an_object_takes_one_input_of_a_supported_kind() {
    let mut se = make_speakeasy(&[]);
    assert_eq!(se.get_report().unwrap_err().to_string(), "Emulator not initialized");
    let error = se.load_module(None, Some(b"not a PE".to_vec()), None).unwrap_err();
    assert_eq!(error.to_string(), "Target file is not a PE");
    let error = se.load_shellcode(None, "arm", Some(vec![0xC3]), None).unwrap_err();
    assert_eq!(error.to_string(), "Unsupported shellcode architecture: \"arm\"");
    se.load_shellcode(None, "AMD64", Some(vec![0xC3]), None).unwrap();
    let error = se.load_shellcode(None, "x86", Some(vec![0xC3]), None).unwrap_err();
    assert_eq!(error.to_string(), "An input is already loaded; use a new Speakeasy object for each input");
}

fn get_error_type(se: &mut Speakeasy) -> Option<String> {
    let report = se.get_report().unwrap();
    report.runs[0].error.as_ref().map(|error| error.r#type.as_str().to_owned())
}

#[test]
fn an_invalid_memory_hook_that_returns_false_stops_the_hooks_after_it_and_fails_the_access() {
    for (result, calls, error) in [
        (true, &[(1, 0x1000_0000), (2, 0x1000_0000)][..], "invalid_read"),
        (false, &[(1, 0x1000_0000)], "internal_error"),
    ] {
        let mut se = make_speakeasy(&[]);
        let address = se.load_shellcode(None, "x86", Some(vec![0; 0x1000]), None).unwrap();
        let seen = Calls::default();
        for (hook, value) in [(1, result), (2, true)] {
            let seen = seen.clone();
            se.add_mem_invalid_hook(move |_, _, address, _, _| {
                seen.borrow_mut().push((hook, address));
                Ok(value)
            });
        }
        run_code(&mut se, address, &decode_hex("a1000000109090c3"));
        assert_eq!(*seen.borrow(), calls);
        assert_eq!(get_error_type(&mut se).as_deref(), Some(error));
    }
}

#[test]
fn an_api_returns_the_value_of_the_last_hook_that_matches() {
    let mut se = make_speakeasy(&[]);
    let address = se.load_shellcode(None, "x86", Some(vec![0; 0x1000]), None).unwrap();
    let calls = Calls::default();
    for (module, name, value) in [("kernel32", "GetTick*", 5), ("*", "GetTickCount", 6), ("ntdll", "*", 7)] {
        let calls = calls.clone();
        let hook = move |emu: &mut _,
                         _: &str,
                         original: Option<speakeasy::hooks::OriginalApi<'_>>,
                         args: &mut Vec<u64>| {
            let ticks = original.unwrap()(emu, args)?;
            calls.borrow_mut().push((value, u64::from(ticks.is_some())));
            Ok(Some(value))
        };
        se.add_api_hook(hook, module, name, 0, None);
    }
    let code = get_tick_count_code(&mut se);
    run_code(&mut se, address, &code);
    assert_eq!(*calls.borrow(), [(5, 1), (6, 1)]);
    assert_eq!(se.get_report().unwrap().runs[0].return_value, Some(6));
}

#[test]
fn an_api_event_has_the_address_of_the_call_with_each_kind_of_hook() {
    for (kind, add_hook, _) in HOOKS {
        let mut se = make_speakeasy(&[]);
        let address = se.load_shellcode(None, "x86", Some(vec![0; 0x1000]), None).unwrap();
        add_hook(&mut se, Calls::default());
        let code = get_tick_count_code(&mut se);
        run_code(&mut se, address, &code);
        let report: serde_json::Value = serde_json::from_str(&se.get_json_report().unwrap()).unwrap();
        assert_eq!(report["runs"][0]["events"][0]["pos"]["pc"], format!("0x{:x}", address + 5), "{kind}");
    }
}

#[test]
fn a_code_hook_sees_only_instructions_that_can_run() {
    let mut se = make_speakeasy(&[]);
    let address = se.load_shellcode(None, "x86", Some(vec![0; 0x1000]), None).unwrap();
    let calls = Calls::default();
    let seen = calls.clone();
    se.add_code_hook(
        move |_, address, size| {
            seen.borrow_mut().push((address, size.into()));
            Ok(())
        },
        1,
        0,
    );
    run_code(&mut se, address, &decode_hex("b800000010ffe0"));
    assert_eq!(get_error_type(&mut se).as_deref(), Some("invalid_fetch"));
    assert_eq!(*calls.borrow(), [(address, 5), (address + 5, 2)]);
}

#[test]
fn an_invalid_instruction_hook_can_continue_after_the_instruction() {
    let mut se = make_speakeasy(&[]);
    let address = se.load_shellcode(None, "x86", Some(vec![0; 0x1000]), None).unwrap();
    se.add_invalid_instruction_hook(|emu| {
        let pc = emu.get_pc();
        emu.set_pc(pc + 2);
        Ok(true)
    });
    run_code(&mut se, address, &decode_hex("0f0b40c3"));
    assert_eq!(get_error_type(&mut se), None);
    assert_eq!(se.get_report().unwrap().runs[0].return_value, Some(1));
}

#[test]
fn a_memory_map_hook_gets_each_new_map() {
    type Map = (u64, u64, Option<String>, u32, u32);
    let mut se = make_speakeasy(&[]);
    se.load_shellcode(None, "x86", Some(vec![0xC3]), None).unwrap();
    let maps = Rc::<RefCell<Vec<Map>>>::default();
    let seen = maps.clone();
    se.add_mem_map_hook(
        move |_, base, size, tag, perms, flags| {
            seen.borrow_mut().push((base, size, tag.map(str::to_owned), perms, flags));
            Ok(())
        },
        1,
        0,
    );
    let base = se.mem_alloc(0x1800, Some(0x2000_0000), Some("x.y")).unwrap();
    // The range at the base is not free now.
    let next = se.mem_alloc(0x10, Some(base), None).unwrap();
    assert_eq!((base, next), (0x2000_0000, 0x2000_2000));
    let expected = [
        (base, 0x2000, Some("x.y.0x20000000".to_owned()), 22, 0),
        (next, 0x1000, Some("speakeasy.None.0x20002000".to_owned()), 22, 0),
    ];
    assert_eq!(*maps.borrow(), expected);
}

#[test]
fn a_hook_stops_the_emulation_and_a_resume_continues_it() {
    let mut se = make_speakeasy(&[]);
    let address = se.load_shellcode(None, "x86", Some(vec![0; 0x1000]), None).unwrap();
    let calls = Calls::default();
    let seen = calls.clone();
    se.add_code_hook(
        move |emu, pc, size| {
            seen.borrow_mut().push((pc - address, size.into()));
            if pc == address + 2 {
                emu.stop();
            }
            Ok(())
        },
        1,
        0,
    );
    run_code(&mut se, address, &decode_hex("90909090c3"));
    assert_eq!(calls.take(), [(0, 1), (1, 1), (2, 1)]);
    assert_eq!(get_error_type(&mut se), None);
    se.resume(address + 1, None).unwrap();
    assert_eq!(calls.take(), [(1, 1), (2, 1)]);
    assert_eq!(se.get_pc().unwrap(), address + 2);
}

#[test]
fn a_huge_allocation_costs_only_its_written_pages() {
    const SIZE: u64 = 1 << 42;
    let mut se = make_speakeasy(&[]);
    let code = se.load_shellcode(None, "amd64", Some(vec![0xC3]), None).unwrap();
    let base = se.mem_alloc(SIZE, None, Some("api.test")).unwrap();
    se.mem_write(base + SIZE - 0x10, b"written text").unwrap();
    assert_eq!(se.mem_read(base + SIZE - 0x1010, 0x100C).unwrap()[0x1000..], *b"written text");
    se.run_shellcode(code, DEFAULT_STACK_COMMIT, 0).unwrap();
    let report = se.get_report().unwrap();
    let layout = &report.runs[0].memory.as_ref().unwrap().layout;
    let region = layout.iter().find(|region| region.base == base).unwrap();
    assert_eq!((region.size, &region.data_ref), (SIZE, &None));
}

/// Make an emulator that records `options` of the memory. The API calls of the code can use the user mode DLLs.
fn make_memory_speakeasy(options: Value) -> Speakeasy {
    let mut config = get_config_value();
    for (key, value) in options.as_object().unwrap() {
        config["memory"][key] = value.clone();
    }
    let config = SpeakeasyConfig::from_json(config).unwrap();
    Speakeasy::new(SpeakeasyOptions { config, ..Default::default() }).unwrap()
}

#[test]
fn each_run_reports_the_contents_of_the_memory_at_its_end() {
    let mut se = make_memory_speakeasy(json!({"final_contents": true}));
    // mov eax, [esp + 4]; mov ecx, [esp + 8]; mov [eax], ecx; ret 8
    let code = se.load_shellcode(None, "x86", Some(decode_hex("8b4424048b4c24088908c20800")), None).unwrap();
    se.run_shellcode(code, DEFAULT_STACK_COMMIT, 0).unwrap();
    let base = se.mem_alloc(0x3000, None, Some("api.test")).unwrap();
    let writes = [(0, 1), (0x2FFC, 2), (0, 1), (0, 0), (0x1000, 3)];
    let mut contents = vec![0; 0x3000];
    let mut expected = Vec::new();
    for (offset, value) in writes {
        se.call(code, &[base + offset, value]).unwrap();
        contents[offset as usize] = value as u8;
        expected.push(contents.clone());
    }
    // The next allocation gets the same address, and no code writes to it.
    se.mem_free(base).unwrap();
    assert_eq!(se.mem_alloc(0x3000, Some(base), Some("api.test")).unwrap(), base);
    let unrelated = se.mem_alloc(0x1000, None, Some("api.test")).unwrap();
    se.call(code, &[unrelated, 1]).unwrap();
    expected.push(vec![0; 0x3000]);

    let report = se.get_report().unwrap();
    let store = &se.emu().unwrap().profiler.artifact_store;
    for (run, contents) in report.runs[1..].iter().zip(expected) {
        let layout = &run.memory.as_ref().unwrap().layout;
        let region = layout.iter().find(|region| region.base == base).unwrap();
        assert!(store.get_bytes(region.data_ref.as_ref().unwrap()).unwrap() == contents);
    }
}

#[test]
fn an_access_counts_for_the_allocation_that_has_the_address_at_that_time() {
    const LOW: u64 = 0x1000_0000;
    const HIGH: u64 = 0x1001_0000;
    let mut se = make_memory_speakeasy(json!({"accesses": true}));
    let address = se.load_shellcode(None, "x86", Some(vec![0; 0x1000]), None).unwrap();
    assert_eq!(se.mem_alloc(0x1000, Some(HIGH), None).unwrap(), HIGH);
    se.add_api_hook(
        |emu, _, _, _| {
            emu.mem_free(HIGH)?;
            let options = MapOptions { base: Some(LOW), ..Default::default() };
            assert_eq!(emu.mem_map(0x20000, options)?, LOW);
            Ok(Some(0))
        },
        "kernel32",
        "GetTickCount",
        0,
        None,
    );
    let entry = se.emu().unwrap().get_proc("kernel32", &"GetTickCount".into()).unwrap() as u32;
    // mov [HIGH], ecx
    let write = [&[0x89, 0x0D], &(HIGH as u32).to_le_bytes()[..]].concat();
    // mov eax, entry; call eax
    let call = [&[0xB8], &entry.to_le_bytes()[..], &[0xFF, 0xD0]].concat();
    run_code(&mut se, address, &[write.clone(), call, write.repeat(2), vec![0xC3]].concat());
    let report = se.get_report().unwrap();
    let regions = &report.runs[0].accesses.as_ref().unwrap().regions;
    let writes = [LOW, HIGH]
        .map(|base| regions.iter().find(|region| region.region == base).map(|region| region.writes));
    assert_eq!(writes, [Some(2), Some(1)]);
}

#[test]
fn a_call_runs_a_function_with_its_arguments_as_a_new_run() {
    let mut se = make_speakeasy(&[]);
    // mov eax, [esp + 4]; add eax, [esp + 8]; ret 8
    let address = se.load_shellcode(None, "x86", Some(decode_hex("8b44240403442408c20800")), None).unwrap();
    se.run_shellcode(address, DEFAULT_STACK_COMMIT, 0).unwrap();
    se.call(address, &[0x30, 0x12]).unwrap();
    let report = se.get_report().unwrap();
    let run = &report.runs[1];
    assert_eq!((run.r#type.as_str(), run.start_address, run.return_value), ("call", address, Some(0x42)));
    assert_eq!(run.args, [0x30, 0x12]);
}

#[test]
fn a_hook_can_remove_itself() {
    let calls = Calls::default();
    let mut se = make_speakeasy(&[]);
    let address = se.load_shellcode(None, "x86", Some(vec![0; 0x1000]), None).unwrap();
    let hook = Rc::new(Cell::new(None));
    let (seen, own) = (calls.clone(), hook.clone());
    let id = se.add_code_hook(
        move |emu, address, size| {
            seen.borrow_mut().push((address, size as u64));
            emu.remove_hook(own.get().unwrap())
        },
        1,
        0,
    );
    hook.set(Some(id));
    run_code(&mut se, address, &decode_hex("9090c3"));
    assert_eq!(*calls.borrow(), [(address, 1)]);
}

/// Run a program of `tests/bins`.
fn run_program(name: &str) -> Report {
    let mut se = make_speakeasy(&[]);
    let module = se.load_module(None, Some(fixtures::read_program(name)), Some(name)).unwrap();
    se.run_module(&module, None).unwrap();
    se.get_report().unwrap()
}

fn get_api_names(run: &RunReport) -> Vec<&str> {
    let events = run.events.iter();
    events
        .filter_map(|event| if let AnyEvent::Api(event) = event { Some(&*event.api_name) } else { None })
        .collect()
}

#[test]
fn a_write_through_a_view_reaches_the_other_shared_views_of_the_section() {
    let report = run_program("section_cases_x86.exe");
    let values: Vec<_> = report.runs.iter().map(|run| run.return_value).collect();
    assert_eq!(values, [Some(0x5678), Some(0x1234)]);
}

#[test]
fn a_thread_starts_with_its_context_and_a_terminated_suspended_thread_does_not_run() {
    for name in ["thread_control_x86.exe", "thread_control_x64.exe"] {
        let report = run_program(name);
        let main = &report.runs[0];
        assert_eq!((&main.error, main.return_value), (&None, Some(3)), "{name}");
        let threads = report.runs[1..].iter();
        let mut values: Vec<_> = threads.map(|run| (run.args[0], run.return_value)).collect();
        // The registers at the end of an APC and of a thread that terminated are not results.
        assert_eq!((values[4].0, values[6].0), (4, 6), "{name}");
        values.remove(6);
        values.remove(4);
        let expected = [(0x99, 0x99), (2, 0x33), (0xBAD, 0xBAD), (5, 5), (3, 3), (7, 5)];
        assert_eq!(values, expected.map(|(arg, value)| (arg, Some(value))), "{name}");
    }
}

#[test]
fn a_sent_message_returns_the_result_of_the_window_procedure() {
    assert_eq!(run_program("send_message_x86.exe").runs[0].return_value, Some(0x321));
}

#[test]
fn a_fault_in_a_finally_block_continues_the_unwind_after_its_scope() {
    let report = run_program("collided_unwind_x64.exe");
    assert_eq!(report.runs[0].return_value, Some(0x105));
}

#[test]
fn a_system_thread_ends_at_its_termination_and_does_not_affect_later_runs() {
    let report = run_program("system_thread_x86.sys");
    let get_run = |kind: &str| report.runs.iter().find(|run| run.r#type.as_str() == kind).unwrap();
    let thread = get_run("thread");
    assert_eq!(get_api_names(thread), ["ntoskrnl.PsTerminateSystemThread"]);
    let export = get_run("export");
    assert_eq!(get_api_names(export), ["ntoskrnl.KeGetCurrentIrql"]);
    let AnyEvent::Api(event) = &export.events[0] else { panic!("an API event") };
    assert_eq!(event.pos.tid, 0);
    let error = export.error.as_ref().unwrap();
    assert_eq!((error.r#type.as_str(), error.address), ("invalid_read", Some(0x10)));
}

#[test]
fn an_attachment_to_a_process_ends_with_its_run() {
    let report = run_program("attach_process_x86.sys");
    let get_run = |kind: &str| report.runs.iter().find(|run| run.r#type.as_str() == kind).unwrap();
    const STATUS_INVALID_PARAMETER: u64 = 0xC000_000D;
    assert_eq!(get_run("driver_entry").return_value, Some(STATUS_INVALID_PARAMETER));
    assert_eq!(get_run("thread").return_value, Some(1));
}

/// Start an emulator without a program, with `network` replaced in the config of the tests.
fn with_network(network: Value, check: impl FnOnce(&mut WindowsEmulator)) {
    let mut config = get_config_value();
    for (key, value) in network.as_object().unwrap() {
        config["network"][key] = value.clone();
    }
    let config = SpeakeasyConfig::from_json(config).unwrap();
    let mut se = Speakeasy::new(SpeakeasyOptions { config, ..Default::default() }).unwrap();
    se.load_shellcode(None, "x86", Some(vec![0xC3]), None).unwrap();
    check(se.emu().unwrap());
}

#[test]
fn a_dns_name_of_the_config_matches_in_any_case() {
    with_network(json!({"dns": {"names": {"C2.Example.COM": "10.9.8.7"}}}), |emu| {
        for name in ["c2.example.com", "C2.EXAMPLE.com"] {
            assert_eq!(NetworkManager::name_lookup(emu, name).as_deref(), Some("10.9.8.7"));
        }
    });
}

#[test]
fn an_http_response_uses_the_byte_fill_of_the_first_default_file_for_the_verb() {
    let get_file = |byte: &str| json!({"mode": "default", "byte_fill": {"byte": byte, "size": 3}});
    let responses = json!([
        {"verb": "POST", "files": [get_file("0x11")]},
        {"verb": "GET", "files": [get_file("0x22")]},
        {"verb": "GET", "files": [get_file("0x33")]},
    ]);
    with_network(json!({"http": {"responses": responses}}), |emu| {
        let instance = emu.netman.new_wininet_inst(None, 0, None, None, 0);
        let request = NetworkManager::open_url(
            emu,
            &instance,
            "http://example.com/a",
            "example.com",
            80,
            "",
            0,
            0,
            false,
        );
        assert_eq!(request.borrow_mut().read_response(100).unwrap(), [0x22; 3]);
    });
}

#[test]
fn the_program_name_of_an_unquoted_command_line_keeps_its_backslashes() {
    let mut config = get_config_value();
    config["process"]["command_line"] = json!("  C:\\tools\\sample.exe \"-a");
    let config = SpeakeasyConfig::from_json(config).unwrap();
    let mut se = Speakeasy::new(SpeakeasyOptions { config, ..Default::default() }).unwrap();
    let name = "child_x86.exe";
    let module = se.load_module(None, Some(fixtures::read_program(name)), Some(name)).unwrap();
    se.run_module(&module, None).unwrap();
    assert!(FileManager::is_image_alias(se.emu().unwrap(), "c:\\tools\\sample.exe"));
}

#[test]
fn a_handler_gets_the_exception_of_a_processor() {
    const BUFFER: u64 = 0x200;
    let mut se = make_speakeasy(&[]);
    let base = se.load_shellcode(None, "x86", Some(vec![0; 0x1000]), None).unwrap();
    let options = MapOptions { perms: PERM_MEM_NONE, tag: Some("test"), ..Default::default() };
    let page = se.emu().unwrap().mem_map(0x1000, options).unwrap();
    let to_bytes = |address: u64| (address as u32).to_le_bytes();
    // mov esi, [esp+4]; mov edi, buffer; mov ecx, 7; rep movsd; mov eax, 1; ret
    let handler =
        [&decode_hex("8b742404bf"), &to_bytes(base + BUFFER)[..], &decode_hex("b907000000f3a5b801000000c3")];
    se.mem_write(base + 0x100, &handler.concat()).unwrap();
    // push handler; push fs:[0]; mov fs:[0], esp
    let install =
        [&[0x68], &to_bytes(base + 0x100)[..], &decode_hex("64ff350000000064892500000000")].concat();
    let zeros = to_bytes(base + 0x300);
    // The code, and the exception code and the parameters
    let cases: [(&str, Vec<u8>, u32, &[u64]); 4] = [
        (
            "mov eax, 5; bound eax, [zeros]",
            [&decode_hex("b8050000006205"), &zeros[..]].concat(),
            0xC000_008C,
            &[],
        ),
        ("cli", vec![0xFA], 0xC000_0096, &[]),
        ("add dword [0x1000], 1", decode_hex("83050010000001"), 0xC000_0005, &[1, 0x1000]),
        (
            "mov eax, page; jmp eax",
            [&[0xB8], &to_bytes(page)[..], &[0xFF, 0xE0]].concat(),
            0xC000_0005,
            &[8, page],
        ),
    ];
    for (name, code, expected, params) in cases {
        run_code(&mut se, base, &[&install[..], &code].concat());
        let record = se.mem_read(base + BUFFER, 0x1C).unwrap();
        let words: Vec<u64> =
            record.chunks(4).map(|word| u32::from_le_bytes(word.try_into().unwrap()) as u64).collect();
        assert_eq!((words[0], words[4]), (expected as u64, params.len() as u64), "{name}");
        assert_eq!(&words[5..5 + params.len()], params, "{name}");
    }
}

#[test]
fn an_access_to_an_address_that_is_not_canonical_has_no_address() {
    let mut se = make_speakeasy(&[]);
    let base = se.load_shellcode(None, "x64", Some(vec![0; 0x1000]), None).unwrap();
    // mov rcx, 0x8000000000000000; mov [rcx], eax
    run_code(&mut se, base, &decode_hex("48b900000000000000808901"));
    let report = se.get_report().unwrap();
    let error = report.runs[0].error.as_ref().unwrap();
    assert_eq!((error.pc, error.address), (Some(base + 10), Some(u64::MAX)));
}

#[test]
fn a_child_that_cannot_load_keeps_the_strings_of_the_process_before_it() {
    const TEXT: &str = "text in the image of the parent";
    let get_strings = |child_base: u32, is_memory_below_full: bool| {
        let mut child = fixtures::read_program("child_at_10000000_x86.exe");
        let header = u32::from_le_bytes(child[0x3C..0x40].try_into().unwrap()) as usize;
        child[header + 0x34..header + 0x38].copy_from_slice(&child_base.to_le_bytes());
        let mut config = get_config_value();
        config["memory"]["strings"] = true.into();
        let config = SpeakeasyConfig::from_json(config).unwrap();
        let mut se = Speakeasy::new(SpeakeasyOptions { config, ..Default::default() }).unwrap();
        let parent = se.load_module(None, Some(fixtures::read_program("parent_x86.exe")), None).unwrap();
        let emu = se.emu().unwrap();
        emu.fileman.add_existing_file("c:\\child.exe", child);
        let base = parent.borrow().base;
        while is_memory_below_full && emu.get_valid_ranges(0x1000, None, None).unwrap().0 < base {
            emu.mem_map(0x1000, MapOptions::default()).unwrap();
        }
        se.add_api_hook(
            move |emu, _, original, arguments| {
                emu.mem_write(base + 0x40, &[TEXT.as_bytes(), &[0]].concat())?;
                original.unwrap()(emu, arguments)
            },
            "kernel32",
            "LocalAlloc",
            0,
            None,
        );
        se.run_module(&parent, None).unwrap();
        let report = se.get_report().unwrap();
        (report.runs.len(), report.strings.unwrap().in_memory.ansi.iter().any(|text| text == TEXT))
    };
    assert_eq!(get_strings(0x1000_0000, false), (2, false));
    // The address of kernel32.
    assert_eq!(get_strings(0x7700_0000, false), (1, true));
    // The command line of the child does not take the base of the parent.
    assert_eq!(get_strings(0x40_0000, true), (2, false));
}

#[test]
fn a_chain_of_child_processes_ends() {
    // The program starts c:\\child.exe, which is a copy of the program.
    let run = |is_each_copy_different: bool| {
        let program = fixtures::read_program("parent_x86.exe");
        let mut se = make_speakeasy(&[("total_time", 30.0)]);
        let parent = se.load_module(None, Some(program.clone()), None).unwrap();
        se.emu().unwrap().fileman.add_existing_file("c:\\child.exe", program.clone());
        let mut copy = program;
        se.add_api_hook(
            move |emu, _, original, arguments| {
                if is_each_copy_different {
                    copy.push(0);
                    FileManager::remove_file(emu, "c:\\child.exe");
                    emu.fileman.add_existing_file("c:\\child.exe", copy.clone());
                }
                original.unwrap()(emu, arguments)
            },
            "kernel32",
            "CreateProcessA",
            0,
            None,
        );
        se.run_module(&parent, None).unwrap();
        let report = se.get_report().unwrap();
        let errors: Vec<_> =
            report.errors.iter().map(|error| error.context_summary.clone().unwrap()).collect();
        (report.runs.len(), errors)
    };
    let equal = "c:\\child.exe: two processes before it ran the same image with the same arguments";
    assert_eq!(run(false), (2, vec![equal.to_owned()]));
    assert_eq!(run(true), (17, vec!["c:\\child.exe: the chain of processes is too long".to_owned()]));
}

//! The hooks and the errors of the `Speakeasy` object.
use std::{cell::RefCell, rc::Rc};

use common::{decode_hex, get_config};
use speakeasy::{
    speakeasy::{ConfigSource, DEFAULT_STACK_COMMIT, Speakeasy, SpeakeasyHook, SpeakeasyOptions},
    windows::winemu::ExitEvent,
};

mod common;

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

type AddHook = fn(&mut Speakeasy, Calls) -> SpeakeasyHook;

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
    assert_eq!(error.to_string(), "Unsupported shellcode architecture: 'arm'");
    se.load_shellcode(None, "AMD64", Some(vec![0xC3]), None).unwrap();
    let error = se.load_shellcode(None, "x86", Some(vec![0xC3]), None).unwrap_err();
    assert_eq!(error.to_string(), "An input is already loaded; use a new Speakeasy object for each input");
}

#[test]
fn a_config_with_a_wrong_value_is_an_error() {
    let config =
        ConfigSource::Dict(speakeasy::pyutil::json::loads(r#"{"limits": {"api_calls": "x"}}"#).unwrap());
    let error = Speakeasy::new(SpeakeasyOptions { config, ..Default::default() }).err().unwrap();
    assert!(error.to_string().starts_with("Invalid config: "), "{error}");
}

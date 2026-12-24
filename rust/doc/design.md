# Design of the Rust version

The Rust version follows the architecture of the Python version, which [`../../doc/architecture.md`](../../doc/architecture.md) describes: the run queue, the native exits, the API resolution order, the loader and the exception dispatch are the same, with the same names. This page gives the place of each part, the places where the structure differs, and the known differences in results.

## Where the parts are

A Python module `speakeasy/x/y.py` is `src/x/y.rs`, and a class or a method has the same name as in Python. A few large Python modules are split:

| Python | Rust |
|---|---|
| `windows/winemu.py` | `windows/winemu.rs` and `windows/winemu/{runs,faults,api_calls,machine,regions}.rs` |
| `profiler.py`, `profiler_events.py` | the same names; the counts of memory accesses are in `engines/access_counts.rs` |
| `engines/unicorn_eng.py` | `engines/icicle_eng.rs`, on top of the other modules of `engines` |
| `config.py` | `config.rs`: `serde` structs, whose `deserialize_with` functions check single values |
| `cli.py`, `cli_config.py` | the same names: `clap` parses the command line, and the JSON schema of the config structs (`schemars`) gives the config flags |
| `struct.py` | `emu_struct.rs` and the macros of the `macros` crate |
| the library pefile | `pe.rs`, on top of the crate `object` |
| the standard library of Python | the standard library of Rust, `chrono` for dates, and `util/` for Windows paths, URLs, wildcards, `printf` conversions and command lines |

Each emulated DLL has one module in `src/winenv/api`, with the handlers in the order of the Python class. The `#[apihook]` attributes keep the export name, the argument count and the calling convention of the Python decorator.

Python objects with more than one owner, such as a process, a thread or an open file, are `Shared<T>`, a reference-counted cell with identity comparison. Errors are variants of `EmuError`, one for each Python exception class that some code catches.

## Where the structure differs

Unicorn calls the hooks of the emulator while guest code runs. The Rust engine calls no code of the emulator. `EmuEngine::start` returns an `EngineExit` when something happens that the emulator must handle, for example a memory fault, an interrupt, an instruction with a code hook, or the end of the instruction count. The loop in `windows/winemu/faults.rs` handles the exit with the code of the matching Python hook and then resumes the engine. So a handler has exclusive access to the emulator, and no state is shared with a callback.

An API handler that calls guest code is a generator in Python. In Rust, the handler returns `HandlerResult::Call` with a function that uses a coroutine object to run the guest and to wait for its result. `windows/guest_callbacks.rs` keeps the frames as in Python.

The counts of instructions, blocks and memory accesses need no hook. The engine adds p-code to each translated block that counts the runs of the block, and calls a small function after each memory access that adds one to a counter of the page. The report needs the accesses of each memory region and of each symbol. A page that small allocations share, or that has symbols, therefore has a counter for each address, see `engines/access_counts.rs`.

## PE files

`pe.rs` reads each PE file. The crate `object` supplies the layout of the structures. `Pe::parse` checks the headers and maps the file to its image as the Windows loader does. The tables come from the mapped image and are found by RVA, because this is the memory that Windows and the guest see. A read past the data of a section gives zeros.

`Pe::parse` rejects a file only if Windows cannot map it: a bad signature, an unsupported machine, or a section outside the image. A malformed table does not reject the file. A reader returns the entries that are usable, and an entry that is not usable does not move the others. Counts and lengths that come from the file have limits, so a crafted table cannot use much time or memory. A file that ends before its section data loads, and the report has a warning for it.

`windows/loaders.rs` makes the loaded image from a `Pe`, and `windows/mapped_imports.rs` reads the imports of an image that is in guest memory.

## The CPU engine

icicle supplies the lifter, the p-code interpreter and the JIT. `engines/vm.rs` has the code cache and the run loop. It runs a block in the interpreter first, and the JIT compiles the block when it is hot.

The instruction semantics come from the SLEIGH specification of Ghidra in `deps/sleigh-x86`. The build script compiles the specification, and the binary contains the result. A specification for a decompiler does not need exact flags, faults or access orders, and malware and the report depend on them. So these modules correct it to the results of a processor. A flag that the manual of Intel leaves undefined gets the value that an Intel processor gives, because packers depend on it.

- `decode.rs` finds the instructions that need a special path and the encodings that are invalid.
- `integer.rs`, `lift.rs` and `emit.rs` replace p-code whose flags, order of accesses or address computation differ.
- `system.rs` runs the instructions that touch segments, descriptor tables, time stamps and other machine state.
- `vector.rs`, `string_compare.rs`, `x87.rs` and `softfloat.rs` implement the vector and floating-point instructions that the specification leaves open.

An instruction counts once when it runs. A write to code takes effect from the next instruction. If an access fails, the registers have the values from before the instruction, and the instruction continues when the emulator repaired the memory. In user mode, a privileged instruction such as `cli` raises `STATUS_PRIVILEGED_INSTRUCTION`. An SSE instruction whose memory operand must have an alignment, a jump to an address that is not canonical and a `bound` outside its limits also raise the exceptions of the processor. The x87 instructions set the exception flags of the status word, but no x87 or SSE instruction raises an unmasked floating-point exception, and the engine does not implement alignment checks through the AC flag.

`tests/engine` replays instructions and programs that Unicorn recorded, and compares registers, flags, memory, the order of accesses and exits. `replay.rs` has the list of the results of Unicorn that are wrong, with a reason for each. It does not compare the numbers of instructions and accesses with Unicorn.

`tests/handlers` calls the API handlers without a guest program, and `tests/reports` runs the programs of `tests/bins` of the repository. Both compare the results with the recorded results of the Python version. `tests/reports` uses the Python version with the corrections of `tests/compare/corrected.py`. `tests/handlers/overrides.json` replaces the results of the calls where the Python version does not follow Windows. The order of the events must be the same. The numbers of instructions and memory accesses, and the ticks that come from them, can differ, so `tests/reports` does not compare them.

## The GDB server

`gdb.rs` runs on the thread of the emulator. While the target is stopped, this thread reads the socket itself. It polls for a short time before it sleeps, so a program that sends one command after the other does not wait for a thread to wake. While the target runs, a second thread reads the socket and stops the engine at Ctrl-C. The server collects its replies and sends them when no more commands wait, so a client can send many commands at once.

No feature of the server adds work to each instruction or memory access:

- A breakpoint marks the translated blocks that contain its address, and only these blocks run step by step. A new breakpoint removes the blocks at its address and no others.
- A watchpoint removes the permission from its bytes, so only an access to these bytes leaves the compiled code.
- A code range is one comparison for each block, in the run loop of `vm.rs`: the loop keeps the addresses around the current pc where the range does not change. If compiled blocks jump to each other without the loop, this comparison must move into the blocks.
- New code is found when the VM translates it. The VM discards the blocks of a page when the guest writes to them, so changed code is always translated again, and the VM then compares the page with the bytes that it had at the last translation.

`gdb/conditions.rs` evaluates the bytecode of the conditions.

## Known differences

The content of `traceback` in a report error names Rust errors, because it describes the source code of the emulator.

Mapped memory costs memory of the host only when the guest or a handler writes it, so an allocation of terabytes succeeds, for which the Python version ends the run with `UC_ERR_NOMEM`. The report has no contents of a region of more than 4 GB.

In kernel mode, the report gives the base of `KUSER_SHARED_DATA` as `0xfffff78000000000`. The Python version gives `0xff78000000000`, because it removes the upper bits.

A run that Ctrl-C or the time limit of the parent process stops has a `per_run_time_limit` error, a return value and its final memory. The Python version omits them if a code or memory hook sees the stop first.

Unicorn translates a whole block before it runs the block. When straight-line code runs into unmapped memory, Python therefore faults before the last instructions of the block, and the engine here runs them.

Where Unicorn does not follow the manual of the processor, the engine follows the manual. Examples are the `int1` instruction, the exact remainder of `fprem`, `cvtps2pd` with a memory operand of 8 bytes, and the flags of an x87 comparison. The fault of an instruction that reads and writes its memory operand, such as `add [eax], al`, is an `invalid_write`, because the processor asks for write access. SS has the selector of the data segment, and Unicorn needs a ring 0 selector there. The flags that the manual leaves undefined, such as the zero flag of `imul`, are those of an Intel processor. The state of the x87 unit and of `MXCSR` at the start is the one that Windows gives to a thread.

The text of an instruction in the report and in the log is the output of Zydis, for example `call [0x00403030]`. Python uses Capstone, which gives `call dword ptr [0x403030]`.

The number of instructions and the numbers of memory accesses in the report are not those of the Python version. Unicorn counts some instructions two times when they change their own code, and splits an access of 16 bytes. An access that faults does not count. The report has no accesses to the descriptor table, which the processor reads when a segment register changes. The coverage omits an instruction that the run only reaches but does not execute, such as the one after `int 0x29`. The time stamp counter gets one tick for each instruction, at a rate of 1 GHz, so that two runs of a sample give the same report.

The text of the help, of the errors of the command line and of the errors of the config comes from `clap`, `serde` and `serde_json`. The exit codes are the same as in Python. An error of the config gives the path of the first wrong field, and the log has no colors and no line wrapping.

The config takes a value only in its JSON type. Pydantic also converts some others, for example `"100"` to a number and `"yes"` or `1` to a boolean. An address and `stack_size` can also be a hex string, and an integer can be a number such as `1e6`. `--raw-offset` and `--entry-point` take no negative number, and `--gdb-port` takes only a port from 0 to 65535. Numbers in the config and on the command line must fit in 64 bits. Paths on the host must be UTF-8. `system.start_time` has the form `2026-10-31T15:15:00Z`, with an optional fraction and with `Z` or an offset such as `+02:00`. Python also takes the short forms of ISO 8601, for example a time without seconds or without the separators. A Python string can hold half of a UTF-16 surrogate pair, and a Rust string shows U+FFFD in its place.

A hook callback that removes a hook calls `remove_hook` of the emulator that it gets, because the `Speakeasy` object is borrowed while the guest runs. The deprecated aliases `add_IN_instruction_hook` and `add_SYSCALL_instruction_hook` do not exist.

pefile rejects some files with a malformed table and drops some export names that are long or have unusual characters. `pe.rs` accepts these files and keeps the names.

The date and time pictures of `GetDateFormat` and `GetTimeFormat` follow Windows, and the years go up to 30827. The Python version knows only some of the pictures, and its years stop at 9999. A wildcard in a file name has only `*` and `?`, and brackets are normal characters. The name of a registry key is not a pattern.

A URL needs no valid host. `InternetCrackUrl`, `InternetOpenUrl` and the download functions take a URL such as `http://[::1`, for which the Python version raises an error. The path of a request keeps its `;` parameters. The report shows a URL with the letters, the escapes and the port that the guest wrote. An invalid port is an error of `InternetCrackUrl`, and `InternetOpenUrl` uses the default port in its place. The recorded HTTP request contains the query of the URL, which the Python version drops, and its path starts with `/`.

The object of a driver has the name of its file, for example `\Driver\sample`. The Python version uses the whole path of the file.

An API handler gives the results of Windows. Where the Python version gives a different result, or ends the run with an `internal_error`, `tests/handlers/overrides.json` has the result of the Rust version for each such call of the scenarios. The docstring of a handler states where the handler is only an approximation of Windows.

The shared views of a section have the same memory, so a write through one view shows in the other views at once. Each view has its own protection. icicle keeps the permissions of a page with its data, so the engine maps a shared page at one view at a time. The first access through another view faults, and the engine moves the page there. A guest that writes through one view and reads through another in a loop therefore runs slower than with one view.

When the guest unmaps a view, the section keeps what the guest wrote. The pages of a section with a file go to the file when a handler reads, writes, copies or deletes the file and at the end of each user-mode run, so a program that writes a file through a view drops it like any other file. `WriteFile` changes the views of the file. All sections of a file share its pages, as on Windows. A view of an image has the layout of the image in memory, and each view is a private copy with all accesses. The Python version loses the data of a view that the guest unmaps, never writes a view to its file, and lets the guest write and execute each view of `MapViewOfFile`.

A thread that has not run starts with the context that `SetThreadContext` gives it. The stack pointer of the context has no effect, because the runs of all threads use one stack. `TerminateThread` removes the run of a suspended thread. A thread that the guest started before keeps its run, because on Windows it runs from its creation. The APC of a suspended thread waits for the resume of the thread. A thread that ended still accepts an APC, because a thread that waits for APCs ends here when its function returns. `SendMessage` calls the window procedure and returns its result. The Python version ignores the context of these threads, lets `ResumeThread` start a terminated thread, runs the APC at once and returns 0 from `SendMessage`.

`PsTerminateSystemThread` fails in a run that has no system thread, for example `DriverEntry`. The attachment of `KeStackAttachProcess` ends with its run. In the Python version, the first ends the run and the second stays for the next runs.

On x64, a fault in a `__finally` block during an unwind continues the unwind after the scope of the block, as on Windows. In kernel mode, a run without a thread has the `tid` 0, and an exception does not walk the x86 registration chain.

The config is checked when it is read. The addresses of DNS names and of network adapters must be IPv4 addresses or empty, a MAC address must have six bytes, and the SID of the user must be valid. DNS names match in any case.

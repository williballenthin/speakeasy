# Speakeasy in Rust

This directory holds the Rust version of Speakeasy. It runs guest code with [icicle](https://github.com/icicle-emu/icicle-emu) where the Python version uses Unicorn. The options of the command line, the config file, the JSON report and the GDB server are the same as in the Python version, so the pages in [`../doc`](../doc/index.md) apply to both.

The result is one program file. The CPU specifications, the export lists, the API signatures and the emulated files are inside it, and it needs no Python, Unicorn or capstone installation.

## Build

A build needs a stable Rust toolchain (edition 2024), a C compiler and CMake, because Zydis is C code. It also needs three submodules of this repository. `deps/open_sleigh` has the x86 processor specification, and the build stops with an error if it is missing. The API signature databases come from `deps/win32json` and `deps/phnt`. Check out the submodules and generate the databases once, from the root of the repository:

```console
$ git submodule update --init --depth 1 deps/open_sleigh deps/win32json deps/phnt
$ python3 scripts/gen_win32_signatures.py
$ python3 scripts/gen_phnt_signatures.py
```

Without the databases, the build prints a warning, and the program knows the arguments only of an API that has a handler. A call of any other API returns 1 with guessed arguments, or ends the run with an `unsupported_api` error if the option `--no-apis-stubs` is set. Then build the program:

```console
$ cd rust
$ cargo build --profile dist
$ target/dist/speakeasy -t sample.exe -o report.json
```

The `release` profile has line tables for debuggers and profilers, and the `dist` profile is stripped.

`tools/build_pgo.py` builds the `dist` profile with profile-guided optimization. It builds an instrumented program, emulates the programs in `tests/bins` with it, and builds the program again with the recorded profile. The result needs 7 to 11 % less CPU time. The script builds twice and needs the LLVM tools of the toolchain:

```console
$ rustup component add llvm-tools
$ python3 tools/build_pgo.py
```

It prints the path of the program. Arguments of the script replace the training programs.

## WebAssembly

The crate in `wasm` is Speakeasy as a WebAssembly module. Its build needs the Rust target `wasm32-wasip1` and `clang`. `run.mjs` runs the module in Node:

```console
$ rustup target add wasm32-wasip1
$ cargo build --profile dist --target wasm32-wasip1 -p speakeasy-wasm
$ node wasm/run.mjs target/wasm32-wasip1/dist/speakeasy_wasm.wasm sample.exe > report.json
```

The tests of the engine and of the reports also run on this target: `cargo test --target wasm32-wasip1 --test vm --test instructions --test reports`.

## Test

`cargo test` runs the tests. Their expected values come from the Python version, from Unicorn or from another reference program: each `generate.py` below `tests/` records them. `tests/handlers/overrides.json` holds the results of the API handlers that follow Windows where the Python version does not. After a change of a handler, `UPDATE_OVERRIDES=1 cargo test --test handlers` writes this file again; review its diff.

The scripts in `tests/compare` run both versions and compare what they do. `baseline.py` stores the reports of the Python version for a directory of samples, and `compare.py` runs the Rust version on the same samples:

```console
$ python tests/compare/baseline.py --corpus samples --out baseline
$ python tests/compare/compare.py --corpus samples --baseline baseline --command target/release/speakeasy
```

The differences of the Python version from Windows that change most reports have corrections in `corrected.py`. With `--command "python tests/compare/corrected.py"`, `baseline.py` runs the Python version with these corrections, so that `compare.py` shows the remaining differences. The corrected reports of the programs in `tests/bins` are the expected values of `tests/reports`.

`handler_diff.py` calls single API handlers in both versions, `cli_diff.py` compares the exit codes and the reports of command lines, and `gdb_diff.py` compares GDB sessions packet by packet. Each script has a `--help` page.

[doc/design.md](doc/design.md) describes how the code follows the Python version and where the two are different.

## Licences

The code has the licence of Speakeasy. The submodule `deps/open_sleigh` is [Open SLEIGH](https://github.com/Garfield1002/open_sleigh), which collects corrections of the community for the processor specifications of [Ghidra](https://github.com/NationalSecurityAgency/ghidra). It is under the Apache License 2.0. The build compiles its x86 specification into the program file, so a distribution of the program file must include the files `LICENCE` and `NOTICE` of the submodule. icicle is available under the MIT licence or the Apache License 2.0.

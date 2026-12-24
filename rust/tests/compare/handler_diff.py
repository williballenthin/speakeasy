"""
Call API handlers in the Python version and in the Rust version, and print each difference.

The input is a JSON list of scenarios: ``{"sample": path of a PE, "config": {}, "steps": [...]}``. The steps are:

    ["alloc", name, hex data]            allocate guest memory
    ["write_ptr", address, value]        write a pointer
    ["call", name, "dll!function", args] call the handler and keep the return value as ``name``
    ["read", address, size]              read guest memory

An address, a value or an argument is a number, a name, or ``name+offset``.
"""

import argparse
import json
import subprocess
import sys
from collections.abc import Generator
from pathlib import Path

from speakeasy import Speakeasy
from speakeasy.profiler import GuestCallbackFrame, Run
from speakeasy.windows import guest_callbacks, objman
from speakeasy.winenv import arch as e_arch
from speakeasy.winenv.api.api import ApiContext, HandlerArgs


class Session:
    def __init__(self, scenario):
        self.se = Speakeasy(config=scenario.get("config") or {})
        module = self.se.load_module(scenario["sample"])
        self.emu = self.se.emu
        self.is_user = hasattr(self.emu, "load_container")
        if self.is_user:
            self.start_process(module)
        self.emu.curr_run = Run()
        self.emu.curr_run.thread = self.emu.curr_thread
        self.names = {}
        self.blocks = []
        self.mask = (1 << 8 * self.emu.get_ptr_size()) - 1

    def start_process(self, module):
        emu = self.emu
        startup = emu.prepare_module_for_emulation(module, None)
        if emu.curr_process is None:
            process = objman.Process(
                emu,
                path=module.emu_path,
                base=module.base,
                pe=module,
                cmdline=emu.get_main_command_line(module.emu_path),
            )
            emu.processes.append(process)
            emu.curr_process = process
            emu.init_crt_command_line()
            emu.om.add_object(process)
        thread = objman.Thread(emu, stack_base=emu.stack_base, stack_commit=module.stack_commit)
        thread.process = emu.curr_process
        emu.om.add_object(thread)
        emu.curr_process.threads.append(thread)
        emu.curr_thread = thread
        for run in startup:
            run.thread = thread
        emu.init_teb(thread, emu.alloc_peb(emu.curr_process))
        emu.curr_mod = module

    def get_value(self, value):
        if isinstance(value, int):
            return value if value >= 0 else value & self.mask
        name, _, offset = value.partition("+")
        return self.names[name] + int(offset or 0)

    def call(self, name, argv):
        emu = self.emu
        dll, function = name.split("!")
        mod, (_, func, argc, conv, _) = emu.get_api_handler(dll, function)
        if argc == e_arch.VAR_ARGS:
            emu.set_func_args(emu.stack_base, 0, *argv, conv=conv)
            argv = []
        sig = emu.get_handler_signature(dll, function, argc)
        if sig is None:
            args = HandlerArgs.from_slots(argv)
        else:
            args = HandlerArgs.from_signature(sig, emu.get_ptr_size(), emu._render_signature_args(sig, argv), argv)
        ctx = ApiContext(func_name=f"{dll}.{function}", args=args)
        previous = emu._active_api_frame
        frame = GuestCallbackFrame(emu.get_stack_ptr(), return_address=0)
        emu._active_api_frame = frame
        try:
            value = func(mod, emu, list(argv), ctx)
            if isinstance(value, Generator):
                value = guest_callbacks.start_api_handler(emu, frame, value)
        finally:
            emu._active_api_frame = previous
        return value, args

    def read(self, address, size):
        try:
            return bytes(self.emu.mem_read(address, size)).hex()
        except Exception:
            return "unmapped"

    def run_step(self, step):
        kind = step[0]
        if kind == "alloc":
            data = bytes.fromhex(step[2])
            address = self.emu.mem_map(len(data), 0x20000000, tag="test")
            self.emu.mem_write(address, data)
            self.names[step[1]] = address
            self.blocks.append((step[1], address, len(data)))
            return None
        if kind == "write_ptr":
            self.emu.write_ptr(self.get_value(step[1]), self.get_value(step[2]))
            return None
        if kind == "read":
            return self.read(self.get_value(step[1]), step[2])
        try:
            value, args = self.call(step[2], [self.get_value(value) for value in step[3]])
        except Exception as error:
            return {"call": step[2], "error": True, "exception": repr(error)}
        value = value if value is None else value & self.mask
        self.names[step[1]] = value or 0
        return {
            "call": step[2],
            "return": value,
            "args": [json.loads(arg.model_dump_json()) for arg in args.get_report_args()],
            "last_error": self.emu.get_last_error() if self.is_user else 0,
            "memory": {name: self.read(address, size) for name, address, size in self.blocks},
        }


def drop_none(value):
    if isinstance(value, dict):
        return {key: drop_none(item) for key, item in value.items() if item is not None}
    if isinstance(value, list):
        return [drop_none(item) for item in value]
    return value


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("binary", type=Path, help="the example program handler_call")
    parser.add_argument("scenarios", type=Path)
    args = parser.parse_args()
    scenarios = json.loads(args.scenarios.read_text())
    process = subprocess.run([args.binary, args.scenarios], capture_output=True, text=True)
    lines = process.stdout.splitlines()
    failures = 0
    for index, scenario in enumerate(scenarios):
        session = Session(scenario)
        results = [result for result in map(session.run_step, scenario["steps"]) if result is not None]
        events = [json.loads(event.model_dump_json()) for event in session.emu.curr_run.events]
        session.se.shutdown()
        if index >= len(lines):
            print(f"scenario {index}: no result: {process.stderr[-2000:]}")
            return 1
        actual = json.loads(lines[index])
        pairs = list(zip(results, actual["results"], strict=True)) + [
            ({"events": events}, {"events": actual["events"]})
        ]
        for expected, result in pairs:
            exception = expected.pop("exception", None) if isinstance(expected, dict) else None
            if drop_none(expected) != drop_none(result):
                failures += 1
                print(f"scenario {index}:\n  python: {json.dumps(drop_none(expected))} {exception or ''}")
                print(f"  rust:   {json.dumps(drop_none(result))}")
    print(f"{failures} differences")
    return int(failures > 0)


if __name__ == "__main__":
    sys.exit(main())

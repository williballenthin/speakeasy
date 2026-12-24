"""
A GDB Remote Serial Protocol (RSP) server for the emulator.

The server implements the all-stop subset of RSP that GDB and IDA use. The emulator thread runs
the commands that read or change the target, and reads their packets from the socket. While the target
runs, a second thread reads the socket, and stops Unicorn when it gets Ctrl-C.
"""

from __future__ import annotations

import collections
import html
import logging
import re
import select
import socket
import threading
from dataclasses import dataclass
from typing import Any

import unicorn.x86_const as ux

from speakeasy.common import CodeHook, Hook, ReadMemHook, WriteMemHook
from speakeasy.gdb_code_watch import CodeRange, CodeWatch, evaluate
from speakeasy.winenv import arch

logger = logging.getLogger(__name__)

_PACKET_SIZE = 0x10000
_INPUT_INTERVAL = 0.02


def _rsp_packet(payload: bytes) -> bytes:
    return b"$" + payload + f"#{sum(payload) & 0xFF:02x}".encode("ascii")


def _rsp_escape(data: bytes) -> bytes:
    return re.sub(rb"[$#}*]", lambda match: b"}" + bytes([match[0][0] ^ 0x20]), data)


def _rsp_unescape(data: bytes) -> bytes:
    return re.sub(rb"}(.)", lambda match: bytes([match[1][0] ^ 0x20]), data, flags=re.DOTALL)


@dataclass(frozen=True)
class ResumeAction:
    step: bool = False
    detach: bool = False
    kill: bool = False


@dataclass(frozen=True)
class StopReason:
    signal: int = 5
    kind: str = ""
    address: int | None = None
    detail: str = ""


@dataclass(frozen=True)
class RegisterInfo:
    name: str
    unicorn_id: int
    size: int
    group: str = ""


class GdbServer:
    """An all-stop RSP server that reads and changes the state of a WindowsEmulator."""

    def __init__(self, emu: Any, port: int, host: str):
        self.emu: Any = emu
        self.host: str = host
        self.port: int = port
        self._listener: socket.socket | None = None
        self._client: socket.socket | None = None
        self._reader: threading.Thread | None = None
        self._commands: collections.deque[bytes | None] = collections.deque()
        self._buffer: bytearray = bytearray()
        self._read_lock: threading.Lock = threading.Lock()
        self._disconnected: bool = False
        self._send_lock: threading.Lock = threading.Lock()
        self._state_lock: threading.Lock = threading.Lock()
        self._closed: threading.Event = threading.Event()
        self._no_ack: bool = False
        self._last_packet: bytes | None = None
        self._running: bool = False
        self._stop_reason: StopReason = StopReason()
        self._stop_pending: bool = False
        self._library_list_changed: bool = False
        # The pc where the client resumed. The first instruction there does not hit its
        # breakpoint, so a resume from a breakpoint stop does not stop again at once.
        self._resume_pc: int | None = None
        self._exec_breakpoints: dict[tuple[int, int, int], int] = {}
        # ``_on_code`` runs for each instruction in a hooked range, so it finds a one-byte breakpoint by
        # a dict lookup and scans only the larger breakpoints.
        self._exec_breakpoint_addresses: dict[int, int] = {}
        self._exec_breakpoint_ranges: tuple[tuple[int, int, int], ...] = ()
        self._read_watchpoints: dict[tuple[int, int], int] = {}
        self._write_watchpoints: dict[tuple[int, int], int] = {}
        self._access_watchpoints: dict[tuple[int, int], int] = {}
        self._registers: list[RegisterInfo] = self._make_registers()
        self._hooks: list[Hook] = []
        self._code_hook: CodeHook | None = None
        # Code hooks limited to the breakpoints, keyed by their inclusive address range.
        self._breakpoint_hooks: dict[tuple[int, int], CodeHook] = {}
        self._read_hook: ReadMemHook | None = None
        self._write_hook: WriteMemHook | None = None
        # Whether the target handles its faults as it does without a debugger.
        self.passes_faults: bool = False
        self._watch: CodeWatch = CodeWatch(emu.emu_eng, self._on_entry)
        self._stops_at_new_code: bool = False
        self._conditions: dict[tuple[int, int, int], tuple[bytes, ...]] = {}
        # The names in lower case that the client catches, an empty set for all, or None.
        self._caught_apis: set[str] | None = None
        self._caught_syscalls: set[int] | None = None
        self._reported_call: int | None = None
        self._syscall_pc: int | None = None
        self._syscall_hooks: list[Hook] = []

    def __enter__(self) -> GdbServer:
        try:
            self.start()
        except BaseException:
            self.close()
            raise
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        traceback: Any,
    ) -> None:
        self.close()

    # ------------------------------------------------------------------
    # Transport

    def start(self) -> None:
        if self.host not in ("127.0.0.1", "localhost"):
            logger.warning("GDB RSP is unauthenticated; exposing it on %s permits target modification", self.host)
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((self.host, self.port))
        listener.listen(1)
        self._listener = listener
        logger.info("Native GDB server listening on %s:%d, waiting for connection...", self.host, self.port)
        client, address = listener.accept()
        client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self._client = client
        logger.info("GDB client connected from %s:%d", *address[:2])
        self._install_hooks()
        self.emu.module_change_listeners.append(self._on_module_change)
        self._reader = threading.Thread(target=self._watch_input, name="speakeasy-gdb-reader", daemon=True)
        self._reader.start()

    def notify_exit(self, code: int) -> None:
        if not self._closed.is_set():
            try:
                self._reply(f"W{code & 0xFF:02x}".encode("ascii"))
            except OSError:
                pass

    def notify_signal(self, signal: int) -> None:
        if not self._closed.is_set():
            try:
                self._reply(f"X{signal & 0xFF:02x}".encode("ascii"))
            except OSError:
                pass

    def close(self) -> None:
        self._closed.set()
        for sock in (self._client, self._listener):
            if sock is not None:
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                try:
                    sock.close()
                except OSError:
                    pass
        if self._on_module_change in self.emu.module_change_listeners:
            self.emu.module_change_listeners.remove(self._on_module_change)
        for hook in self._hooks:
            try:
                self.emu.remove_hook(hook)
            except Exception:
                pass

    @staticmethod
    def _extract_packet(buffer: bytearray) -> tuple[bytes, bytes, bool] | None:
        if not buffer or buffer[0] != ord("$"):
            return None
        marker = buffer.find(b"#", 1)
        if marker < 0 or len(buffer) < marker + 3:
            return None
        raw = bytes(buffer[: marker + 3])
        encoded = bytes(buffer[1:marker])
        try:
            checksum = int(buffer[marker + 1 : marker + 3], 16)
            valid = len(encoded) <= _PACKET_SIZE and not encoded.endswith(b"}") and checksum == (sum(encoded) & 0xFF)
        except ValueError:
            valid = False
        del buffer[: marker + 3]
        return raw, _rsp_unescape(encoded), valid

    def _watch_input(self) -> None:
        """
        Read the socket while the target runs, so that Ctrl-C or the end of the connection stops it.

        While the target is stopped, the emulator thread reads the socket itself. A thread switch for each packet
        would cost more than the packet.
        """
        while not self._closed.wait(_INPUT_INTERVAL):
            if not self._running or not self._read_lock.acquire(blocking=False):
                continue
            try:
                assert self._client is not None
                if self._running and select.select([self._client], [], [], 0)[0]:
                    self._receive()
            except (OSError, ValueError):
                break
            finally:
                self._read_lock.release()
            if self._disconnected:
                break

    def _receive(self) -> None:
        """Read from the socket, and add the packets to the commands."""
        assert self._client is not None
        buffer = self._buffer
        try:
            data = self._client.recv(65536)
        except OSError:
            data = b""
        buffer.extend(data)
        while buffer:
            value = buffer[0]
            if value == 3:
                del buffer[:1]
                self._interrupt()
                continue
            if value in (ord("+"), ord("-")):
                del buffer[:1]
                if value == ord("-") and self._last_packet is not None:
                    self._send_raw(self._last_packet)
                continue
            if value != ord("$"):
                del buffer[:1]
                continue
            packet = self._extract_packet(buffer)
            if packet is None:
                break
            _raw, payload, valid = packet
            if not valid:
                if not self._no_ack:
                    self._send_raw(b"-")
                continue
            if not self._no_ack:
                self._send_raw(b"+")
            self._commands.append(payload)
        if len(buffer) > _PACKET_SIZE + 4:
            logger.warning("Closing GDB connection after oversized or incomplete RSP packet")
            data = b""
        if not data:
            self._disconnected = True
            self._commands.append(None)
            # If the client disconnects while the target runs, stop the run. ``command_loop`` then reads
            # None and detaches.
            self._request_stop(StopReason(signal=2, kind="interrupt"))

    def _get_command(self) -> bytes | None:
        while not self._commands:
            with self._read_lock:
                if not self._commands:
                    self._receive()
        return self._commands.popleft()

    def _send_raw(self, data: bytes) -> None:
        if self._client is None:
            return
        with self._send_lock:
            self._client.sendall(data)

    def _reply(self, payload: bytes, *, binary: bool = False) -> None:
        if binary:
            payload = payload[:1] + _rsp_escape(payload[1:])
        packet = _rsp_packet(payload)
        self._last_packet = packet
        self._send_raw(packet)

    # ------------------------------------------------------------------
    # Execution lifecycle

    def command_loop(self, reason: StopReason | None = None) -> ResumeAction:
        if reason is not None:
            if self._syscall_pc is not None:
                self.emu.set_pc(self._syscall_pc)
                self._syscall_pc = None
            self._stop_reason = reason
            try:
                self._reply(self._stop_reply(reason))
            except OSError:
                return ResumeAction(detach=True)
        with self._state_lock:
            self._running = False
            self._stop_pending = False

        while not self._closed.is_set():
            payload = self._get_command()
            if payload is None:
                return ResumeAction(detach=True)
            try:
                action = self._handle_command(payload)
            except OSError:
                return ResumeAction(detach=True)
            except Exception:
                logger.warning("unhandled exception processing GDB command %r", payload, exc_info=True)
                try:
                    self._reply(b"E01")
                except OSError:
                    return ResumeAction(detach=True)
                continue
            if action is not None:
                if not payload.startswith(b"vCont;r"):
                    self._watch.end_step()
                if not action.detach and not action.kill:
                    # Set ``_running`` now, so that a Ctrl-C before ``begin_run`` gives a pending
                    # interrupt and not a ``?`` command.
                    with self._state_lock:
                        self._running = True
                        self._resume_pc = self.emu.get_pc()
                return action
        return ResumeAction(detach=True)

    def begin_run(self, action: ResumeAction) -> bool:
        with self._state_lock:
            self._running = True
            if self._stop_pending:
                return False
            self._stop_reason = StopReason()
            if self._resume_pc != self.emu.get_pc():
                # A run that starts at another pc, such as the run after a fault, skips no breakpoint.
                self._resume_pc = None
        self._refresh_hooks()
        return True

    def finish_run(self, action: ResumeAction) -> StopReason | None:
        with self._state_lock:
            self._running = False
            # A later run that starts on a breakpoint hits it.
            self._resume_pc = None
            if self._stop_pending:
                return self._stop_reason
        if action.step:
            return StopReason(kind="step")
        return None

    def _request_stop(self, reason: StopReason) -> None:
        with self._state_lock:
            if not self._running or self._stop_pending:
                return
            self._stop_reason = reason
            self._stop_pending = True
        # A memory hook runs before the instruction completes. If the server stopped Unicorn here, the
        # write could complete at an unchanged pc, and a resume would run the instruction again. So
        # ``_on_code`` stops a watch at the next instruction, or the run loop stops when Unicorn
        # returns by itself, for example after a single step or at a native exit.
        if reason.kind not in ("watch", "rwatch", "awatch") and self.emu.emu_eng is not None:
            self.emu.emu_eng.stop()

    def has_pending_stop(self) -> bool:
        with self._state_lock:
            return self._stop_pending

    def pending_stop_reason(self) -> StopReason | None:
        with self._state_lock:
            return self._stop_reason if self._stop_pending else None

    def _on_module_change(self) -> None:
        with self._state_lock:
            self._library_list_changed = True
        self._request_stop(StopReason(kind="library"))

    def _interrupt(self) -> None:
        with self._state_lock:
            running = self._running
        if running:
            self._request_stop(StopReason(signal=2, kind="interrupt"))
        else:
            self._commands.append(b"?")

    # ------------------------------------------------------------------
    # Watches for tools

    def _is_met(self, conditions: tuple[bytes, ...]) -> bool:
        def read_register(index: int) -> int:
            return int.from_bytes(self._read_register_value(index)[:8], "little")

        def read_memory(address: int, size: int) -> bytes:
            return bytes(self.emu.mem_read(address, size))

        for condition in conditions:
            try:
                if evaluate(condition, read_register, read_memory, lambda index: self._watch.time if index == 1 else 0):
                    return True
            except Exception:
                return True
        return not conditions

    def _on_new_code(self, address: int) -> None:
        if self._stops_at_new_code:
            self._request_stop(StopReason(kind="newcode", address=address))

    def check_start(self, address: int) -> bool:
        """Look for new code where the target starts, and return whether it must stop there."""
        return self._watch.check_code(address) and self.has_pending_stop()

    def enter_code(self, address: int) -> None:
        """Handle a fetch from a code range that the target was not in."""
        if self.check_start(address):
            return
        if self._watch.step_range is not None:
            self._reported_call = address
            self._request_stop(StopReason(kind="step"))
            return
        self._watch.enter(address)

    def _on_entry(self, address: int, entered: CodeRange) -> None:
        if entered.is_stop and self._is_met(entered.conditions):
            self._request_stop(StopReason(kind="entered", address=address))

    def _report_call(self, address: int, is_caught: bool) -> bool:
        reported, self._reported_call = self._reported_call, None
        if reported == address or not is_caught:
            return False
        self._reported_call = address
        return True

    def catch_api(self, entry: Any) -> bool:
        """Stop at an API call that the client catches, once for each call. Return whether the target stops."""
        names = self._caught_apis
        name = f"{entry.dll}.{entry.name}"
        is_caught = names is not None and (not names or name.lower() in names or str(entry.name).lower() in names)
        is_stepping = self._watch.step_range is not None
        if not self._report_call(entry.address, is_caught or is_stepping):
            return False
        if not is_caught:
            self._request_stop(StopReason(kind="step"))
            return True
        self._request_stop(StopReason(kind="api", address=entry.address, detail=f"{name},{self._watch.tick():x}"))
        return True

    def _on_syscall(self, _emu: Any) -> None:
        number = self._uc.reg_read(ux.UC_X86_REG_EAX)
        address = self.emu.get_pc()
        names = self._caught_syscalls
        if self._report_call(address, names is not None and (not names or number in names)):
            self._syscall_pc = address
            self._request_stop(StopReason(kind="syscall_entry", address=number))

    @staticmethod
    def _parse_catch(text: bytes) -> list[bytes] | None:
        mode, *items = text.split(b";")
        if mode not in (b"0", b"1"):
            raise ValueError
        return items if mode == b"1" else None

    @staticmethod
    def _parse_conditions(items: list[bytes]) -> tuple[bytes, ...]:
        conditions = []
        for item in items:
            if not item.startswith(b"X"):
                continue
            size, code = item[1:].split(b",", 1)
            data = bytes.fromhex(code.decode("ascii"))
            if len(data) != int(size, 16):
                raise ValueError
            conditions.append(data)
        return tuple(conditions)

    def _parse_code_ranges(self, text: bytes) -> list[CodeRange]:
        ranges: list[CodeRange] = []
        for item in filter(None, text.split(b";")):
            if item.startswith(b"X"):
                ranges[-1].conditions += self._parse_conditions([item])
                continue
            mode, begin_text, size_text = item.split(b",")
            begin, size = int(begin_text, 16), int(size_text, 16)
            if mode[:1] not in (b"r", b"s") or size <= 0:
                raise ValueError
            group = int(mode[1:], 16) if mode[1:] else begin
            ranges.append(CodeRange(begin, begin + size - 1, group, mode[:1] == b"s"))
        ranges.sort(key=lambda r: r.begin)
        if any(b.begin <= a.end for a, b in zip(ranges, ranges[1:], strict=False)):
            raise ValueError
        return ranges

    def _handle_watch_command(self, payload: bytes) -> bytes | None:
        """Handle the packets that set and read the watches. Return ``None`` for another packet."""
        name, _, value = payload.partition(b":")
        try:
            if name == b"QPassSignals":
                self.passes_faults = any(int(signal, 16) == 0xB for signal in value.split(b";") if signal)
                self.emu._should_stop_on_faults = not self.passes_faults
            elif name == b"QCatchSyscalls":
                numbers = self._parse_catch(value)
                self._caught_syscalls = None if numbers is None else {int(number, 16) for number in numbers}
                if numbers is not None and not self._syscall_hooks:
                    for insn in (ux.UC_X86_INS_SYSCALL, ux.UC_X86_INS_SYSENTER):
                        self._syscall_hooks.append(self.emu.add_instruction_hook(self._on_syscall, insn=insn))
                    self._hooks.extend(self._syscall_hooks)
            elif name == b"QSpeakeasy.CatchApi":
                names = self._parse_catch(value)
                self._caught_apis = None if names is None else {item.decode("ascii").lower() for item in names}
            elif name == b"QSpeakeasy.CodeRanges":
                self._watch.set_ranges(self._parse_code_ranges(value))
            elif name == b"qSpeakeasy.CodeRanges":
                return ";".join(
                    "/".join(
                        f"{'' if source is None else format(source, 'x')},{e.count:x},{e.address:x},0,{e.time:x}"
                        for source, e in r.entries.items()
                    )
                    for r in self._watch.ranges
                ).encode("ascii")
            elif name == b"QSpeakeasy.NewCode":
                if value not in (b"off", b"record", b"stop"):
                    raise ValueError
                self._stops_at_new_code = value == b"stop"
                self._watch.track_new_code(None if value == b"off" else self._on_new_code)
            elif name == b"qSpeakeasy.NewCode":
                entries, self._watch.new_code = self._watch.new_code, []
                return b"l" + ";".join(f"{e.address:x},0,{e.time:x}" for e in entries).encode("ascii")
            else:
                return None
        except (ValueError, IndexError, UnicodeDecodeError):
            return b"E01"
        return b"OK"

    def _install_hooks(self) -> None:
        self._code_hook = self.emu.add_code_hook(self._on_code)
        self._read_hook = self.emu.add_mem_read_hook(self._on_read)
        self._write_hook = self.emu.add_mem_write_hook(self._on_write)
        self._hooks.extend((self._code_hook, self._read_hook, self._write_hook))
        self._refresh_hooks()

    @staticmethod
    def _set_hook_enabled(hook: Any | None, enabled: bool) -> None:
        if hook is None:
            return
        if enabled and not hook.added:
            # A detached hook is disabled, and ``add`` keeps that state.
            hook.add()
            hook.enable()
        elif not enabled and hook.added:
            # A disabled hook still calls Python for each event, so remove the Unicorn hook.
            hook.detach()

    def _breakpoint_ranges(self) -> set[tuple[int, int]]:
        """
        Get the inclusive address ranges of the exec breakpoints.

        This method merges the overlapping and adjacent breakpoints, so that no instruction calls two hooks.
        """
        ranges: list[tuple[int, int]] = []
        for begin, size, _ in sorted(self._exec_breakpoints):
            end = begin + size - 1
            if ranges and begin <= ranges[-1][1] + 1:
                ranges[-1] = (ranges[-1][0], max(ranges[-1][1], end))
            else:
                ranges.append((begin, end))
        return set(ranges)

    def _refresh_hooks(self) -> None:
        code_hook_added = self._code_hook is not None and self._code_hook.added
        # ``_on_code`` stops a watch at the next instruction, so while a watchpoint is set, the code hook
        # runs for each instruction. Otherwise only the breakpoint ranges have code hooks.
        watching = bool(self._read_watchpoints or self._write_watchpoints or self._access_watchpoints)
        self._set_hook_enabled(self._code_hook, watching)
        hook_added = self._code_hook is not None and self._code_hook.added and not code_hook_added
        wanted = set() if watching else self._breakpoint_ranges()
        for key in self._breakpoint_hooks.keys() - wanted:
            hook = self._breakpoint_hooks.pop(key)
            self._hooks.remove(hook)
            self.emu.remove_hook(hook)
        for begin, end in wanted - self._breakpoint_hooks.keys():
            hook = self.emu.add_code_hook(self._on_code, begin=begin, end=end)
            self._breakpoint_hooks[(begin, end)] = hook
            self._hooks.append(hook)
            hook_added = True
        if hook_added:
            # Unicorn does not call a new hook from code that it translated before the hook was added.
            self.emu.emu_eng.flush_translations()
        self._set_hook_enabled(self._read_hook, bool(self._read_watchpoints or self._access_watchpoints))
        self._set_hook_enabled(self._write_hook, bool(self._write_watchpoints or self._access_watchpoints))

    def _on_code(self, _emu: Any, address: int, _size: int) -> bool:
        reason = self.pending_stop_reason()
        if reason is not None and reason.kind in ("watch", "rwatch", "awatch"):
            # The watched instruction completed. Stop before the next instruction, and keep the
            # reason and the address of the watch stop.
            self.emu.emu_eng.stop()
            return True
        if self._resume_pc == address:
            self._resume_pc = None
            return True
        bp_type = self._exec_breakpoint_addresses.get(address)
        hits = [] if bp_type is None else [(address, 1, bp_type)]
        hits += [r for r in self._exec_breakpoint_ranges if r[0] <= address < r[0] + r[1]]
        hit = next((hit for hit in hits if self._is_met(self._conditions.get(hit, ()))), None)
        if hit is not None:
            bp_type = hit[2]
            kind = "swbreak" if bp_type == 0 else "hwbreak"
            self._request_stop(StopReason(kind=kind, address=address))
        return True

    def _on_read(self, _emu: Any, _access: int, address: int, size: int, _value: int) -> bool:
        if (watched := self._find_watchpoint(self._access_watchpoints, address, size)) is not None:
            self._request_stop(StopReason(kind="awatch", address=watched))
        elif (watched := self._find_watchpoint(self._read_watchpoints, address, size)) is not None:
            self._request_stop(StopReason(kind="rwatch", address=watched))
        return True

    def _on_write(self, _emu: Any, _access: int, address: int, size: int, _value: int) -> bool:
        if (watched := self._find_watchpoint(self._access_watchpoints, address, size)) is not None:
            self._request_stop(StopReason(kind="awatch", address=watched))
        elif (watched := self._find_watchpoint(self._write_watchpoints, address, size)) is not None:
            self._request_stop(StopReason(kind="watch", address=watched))
        return True

    @staticmethod
    def _find_watchpoint(watchpoints: dict[tuple[int, int], int], address: int, size: int) -> int | None:
        """
        Get the first address of the access in a watchpoint that the access overlaps.

        Clients find the watchpoint of a stop by this address, so it must be in the watched range.
        """
        end = address + size
        return next(
            (max(address, begin) for begin, length in watchpoints if begin < end and address < begin + length), None
        )

    # ------------------------------------------------------------------
    # Commands

    def _handle_command(self, payload: bytes) -> ResumeAction | None:
        if payload.startswith(b"qSupported"):
            self._reply(
                b"PacketSize=10000;qXfer:features:read+;qXfer:libraries:read+;"
                b"qXfer:exec-file:read+;qXfer:threads:read+;qXfer:memory-map:read+;"
                b"QStartNoAckMode+;vContSupported+;swbreak+;hwbreak+;binary-upload+;ConditionalBreakpoints+;"
                b"QCatchSyscalls+;QPassSignals+;QSpeakeasy.CodeRanges+;QSpeakeasy.NewCode+;QSpeakeasy.CatchApi+"
            )
        elif payload == b"QStartNoAckMode":
            self._reply(b"OK")
            self._no_ack = True
        elif (response := self._handle_watch_command(payload)) is not None:
            self._reply(response)
        elif payload == b"?":
            self._reply(self._stop_reply(self._stop_reason))
        elif payload == b"g":
            self._read_registers()
        elif payload.startswith(b"G"):
            self._write_registers(payload[1:])
        elif payload.startswith(b"p"):
            self._read_register(payload[1:])
        elif payload.startswith(b"P"):
            self._write_register(payload[1:])
        elif payload.startswith(b"m"):
            self._read_memory(payload[1:])
        elif payload.startswith(b"x"):
            self._read_memory_binary(payload[1:])
        elif payload.startswith(b"M"):
            self._write_memory_hex(payload[1:])
        elif payload.startswith(b"X"):
            self._write_memory_binary(payload[1:])
        elif payload[:1] in (b"Z", b"z"):
            self._change_breakpoint(payload)
        elif payload.startswith(b"qXfer:"):
            response = self._handle_xfer(payload)
            self._reply(response if response is not None else b"", binary=response is not None)
        elif payload in (b"qAttached",) or payload.startswith(b"qAttached:"):
            self._reply(b"1")
        elif payload == b"qC":
            self._reply(b"QC1")
        elif payload == b"qfThreadInfo":
            self._reply(b"m1")
        elif payload == b"qsThreadInfo":
            self._reply(b"l")
        elif payload.startswith(b"qGetTIBAddr:"):
            self._reply(f"{self._teb_address():x}".encode("ascii"))
        elif payload.startswith(b"qSymbol"):
            self._reply(b"OK")
        elif payload.startswith(b"H"):
            self._thread_command(payload)
        elif payload.startswith(b"T"):
            self._reply(b"OK" if payload[1:] in (b"1", b"0", b"-1") else b"E01")
        elif payload == b"vCont?":
            self._reply(b"vCont;c;C;s;S;r")
        elif payload.startswith(b"vCont;"):
            return self._resume_command(payload[6:])
        elif payload[:1] in (b"c", b"s", b"C", b"S"):
            # The emulator does not deliver signals, so the server ignores the signal of C and S.
            address = payload[1:] if payload[:1] in (b"c", b"s") else payload[1:].partition(b";")[2]
            if address:
                try:
                    self.emu.set_pc(int(address, 16))
                except ValueError:
                    self._reply(b"E01")
                    return None
            return ResumeAction(step=payload[:1] in (b"s", b"S"))
        elif payload.startswith(b"D"):
            self._reply(b"OK")
            return ResumeAction(detach=True)
        elif payload == b"k":
            # RSP gives no reply to k, but lldb waits for an exit reply, because lldb-server sends one.
            # GDB does not read the reply.
            self._reply(b"X09")
            return ResumeAction(kill=True)
        elif payload.startswith(b"vKill"):
            self._reply(b"OK")
            return ResumeAction(kill=True)
        elif payload == b"!":
            self._reply(b"")
        else:
            self._reply(b"")
        return None

    def _resume_command(self, actions: bytes) -> ResumeAction | None:
        if actions[:1] == b"r":
            begin, end = (int(value, 16) for value in actions[1:].split(b":")[0].split(b","))
            if begin > end:
                raise ValueError
            if begin == end:
                return ResumeAction(step=True)
            self._watch.step_in_range(begin, end, self.emu.get_pc())
            return ResumeAction()
        action_list = actions.split(b";")
        step = any(item[:1] in (b"s", b"S") for item in action_list if item)
        resume = step or any(item[:1] in (b"c", b"C") for item in action_list if item)
        if not resume:
            self._reply(b"E01")
            return None
        return ResumeAction(step=step)

    def _thread_command(self, payload: bytes) -> None:
        if len(payload) < 3 or payload[1:2] not in (b"g", b"c"):
            self._reply(b"E01")
            return
        self._reply(b"OK" if payload[2:] in (b"0", b"1", b"-1") else b"E01")

    def _change_breakpoint(self, payload: bytes) -> None:
        try:
            set_breakpoint = payload[:1] == b"Z"
            bp_type_text, address_text, size_text = payload[1:].split(b",", 2)
            bp_type = int(bp_type_text, 16)
            address = int(address_text, 16)
            size = int(size_text.split(b";", 1)[0], 16)
            if bp_type in (0, 1):
                # For a breakpoint, the third field is a kind and not a length. IDA sends kind 0 for a breakpoint
                # that it adds with size 0, and a length for a range breakpoint. Kind 0 stops at one instruction.
                size = max(size, 1)
            if size <= 0:
                raise ValueError
            if bp_type in (0, 1):
                exec_key = (address, size, bp_type)
                if set_breakpoint:
                    self._exec_breakpoints[exec_key] = bp_type
                    self._conditions[exec_key] = self._parse_conditions(size_text.split(b";")[1:])
                else:
                    self._exec_breakpoints.pop(exec_key, None)
                breakpoints = self._exec_breakpoints.items()
                self._exec_breakpoint_addresses = {begin: t for (begin, length, _), t in breakpoints if length == 1}
                self._exec_breakpoint_ranges = tuple(
                    (begin, length, t) for (begin, length, _), t in breakpoints if length > 1
                )
            elif bp_type in (2, 3, 4):
                target = {2: self._write_watchpoints, 3: self._read_watchpoints, 4: self._access_watchpoints}[bp_type]
                if set_breakpoint:
                    target[(address, size)] = bp_type
                else:
                    target.pop((address, size), None)
            else:
                self._reply(b"")
                return
            self._refresh_hooks()
            self._reply(b"OK")
        except ValueError:
            self._reply(b"E01")
        except Exception:
            logger.warning("breakpoint command failed: %r", payload, exc_info=True)
            self._reply(b"E01")

    # ------------------------------------------------------------------
    # Registers and memory

    def _make_registers(self) -> list[RegisterInfo]:
        definitions: list[tuple[str, int, int] | tuple[str, int, int, str]]
        if self.emu.get_arch() == arch.ARCH_AMD64:
            definitions = [
                ("rax", ux.UC_X86_REG_RAX, 8),
                ("rbx", ux.UC_X86_REG_RBX, 8),
                ("rcx", ux.UC_X86_REG_RCX, 8),
                ("rdx", ux.UC_X86_REG_RDX, 8),
                ("rsi", ux.UC_X86_REG_RSI, 8),
                ("rdi", ux.UC_X86_REG_RDI, 8),
                ("rbp", ux.UC_X86_REG_RBP, 8),
                ("rsp", ux.UC_X86_REG_RSP, 8),
                *((f"r{i}", getattr(ux, f"UC_X86_REG_R{i}"), 8) for i in range(8, 16)),
                ("rip", ux.UC_X86_REG_RIP, 8),
                ("eflags", ux.UC_X86_REG_EFLAGS, 4),
            ]
        else:
            definitions = [
                ("eax", ux.UC_X86_REG_EAX, 4),
                ("ecx", ux.UC_X86_REG_ECX, 4),
                ("edx", ux.UC_X86_REG_EDX, 4),
                ("ebx", ux.UC_X86_REG_EBX, 4),
                ("esp", ux.UC_X86_REG_ESP, 4),
                ("ebp", ux.UC_X86_REG_EBP, 4),
                ("esi", ux.UC_X86_REG_ESI, 4),
                ("edi", ux.UC_X86_REG_EDI, 4),
                ("eip", ux.UC_X86_REG_EIP, 4),
                ("eflags", ux.UC_X86_REG_EFLAGS, 4),
            ]
        definitions.extend(
            (name, reg, 4)
            for name, reg in (
                ("cs", ux.UC_X86_REG_CS),
                ("ss", ux.UC_X86_REG_SS),
                ("ds", ux.UC_X86_REG_DS),
                ("es", ux.UC_X86_REG_ES),
                ("fs", ux.UC_X86_REG_FS),
                ("gs", ux.UC_X86_REG_GS),
            )
        )
        definitions.extend((f"st{i}", getattr(ux, f"UC_X86_REG_FP{i}"), 10, "float") for i in range(8))
        definitions.extend(
            (name, reg, 4, "float")
            for name, reg in (
                ("fctrl", ux.UC_X86_REG_FPCW),
                ("fstat", ux.UC_X86_REG_FPSW),
                ("ftag", ux.UC_X86_REG_FPTAG),
                ("fiseg", ux.UC_X86_REG_FCS),
                ("fioff", ux.UC_X86_REG_FIP),
                ("foseg", ux.UC_X86_REG_FDS),
                ("fooff", ux.UC_X86_REG_FDP),
                ("fop", ux.UC_X86_REG_FOP),
            )
        )
        xmm_count = 16 if self.emu.get_arch() == arch.ARCH_AMD64 else 8
        definitions.extend((f"xmm{i}", getattr(ux, f"UC_X86_REG_XMM{i}"), 16, "vector") for i in range(xmm_count))
        definitions.append(("mxcsr", ux.UC_X86_REG_MXCSR, 4, "vector"))
        return [RegisterInfo(*definition) for definition in definitions]

    @property
    def _uc(self) -> Any:
        return self.emu.emu_eng.emu

    def _read_register_value(self, index: int) -> bytes:
        register = self._registers[index]
        value = self._uc.reg_read(register.unicorn_id)
        if register.name.startswith("st"):
            mantissa, exponent = value
            return int(mantissa).to_bytes(8, "little") + int(exponent).to_bytes(2, "little")
        return (int(value) & ((1 << (8 * register.size)) - 1)).to_bytes(register.size, "little")

    def _read_registers(self) -> None:
        try:
            data = b"".join(self._read_register_value(index).hex().encode() for index in range(len(self._registers)))
            self._reply(data)
        except Exception:
            self._reply(b"E01")

    def _write_registers(self, encoded: bytes) -> None:
        try:
            data = bytes.fromhex(encoded.decode("ascii"))
            offset = 0
            for register in self._registers:
                register_data = data[offset : offset + register.size]
                if len(register_data) != register.size:
                    raise ValueError
                self._write_register_value(register, register_data)
                offset += register.size
            if offset != len(data):
                raise ValueError
            self._reply(b"OK")
        except Exception:
            self._reply(b"E01")

    def _write_register_value(self, register: RegisterInfo, value: bytes) -> None:
        if register.name.startswith("st"):
            mantissa = int.from_bytes(value[:8], "little")
            exponent = int.from_bytes(value[8:], "little")
            self._uc.reg_write(register.unicorn_id, (mantissa, exponent))
        else:
            self._uc.reg_write(register.unicorn_id, int.from_bytes(value, "little"))

    def _read_register(self, encoded_index: bytes) -> None:
        try:
            index = int(encoded_index, 16)
            if index < 0:
                raise IndexError
            self._reply(self._read_register_value(index).hex().encode("ascii"))
        except (ValueError, IndexError):
            self._reply(b"E01")

    def _write_register(self, payload: bytes) -> None:
        try:
            index_text, value_text = payload.split(b"=", 1)
            index = int(index_text, 16)
            if index < 0:
                raise IndexError
            register = self._registers[index]
            value = bytes.fromhex(value_text.decode("ascii"))
            if len(value) != register.size:
                raise ValueError
            self._write_register_value(register, value)
            self._reply(b"OK")
        except (ValueError, IndexError, UnicodeDecodeError):
            self._reply(b"E01")

    def _read_memory(self, payload: bytes) -> None:
        try:
            address_text, size_text = payload.split(b",", 1)
            address, size = int(address_text, 16), int(size_text, 16)
            if address < 0 or size < 0 or size > _PACKET_SIZE // 2:
                raise ValueError
            self._reply(bytes(self.emu.mem_read(address, size)).hex().encode("ascii"))
        except Exception:
            self._reply(b"E01")

    def _read_memory_binary(self, payload: bytes) -> None:
        try:
            address_text, size_text = payload.split(b",", 1)
            address, size = int(address_text, 16), int(size_text, 16)
            if address < 0 or size < 0 or size > _PACKET_SIZE // 2:
                raise ValueError
            self._reply(b"b" + bytes(self.emu.mem_read(address, size)), binary=True)
        except Exception:
            self._reply(b"E01")

    def _write_memory_hex(self, payload: bytes) -> None:
        try:
            info, encoded = payload.split(b":", 1)
            address_text, size_text = info.split(b",", 1)
            address, size = int(address_text, 16), int(size_text, 16)
            data = bytes.fromhex(encoded.decode("ascii"))
            if address < 0 or size < 0 or len(data) != size:
                raise ValueError
            self.emu.mem_write(address, data)
            self._reply(b"OK")
        except Exception:
            self._reply(b"E01")

    def _write_memory_binary(self, payload: bytes) -> None:
        try:
            info, data = payload.split(b":", 1)
            address_text, size_text = info.split(b",", 1)
            address, size = int(address_text, 16), int(size_text, 16)
            if address < 0 or size < 0 or len(data) != size:
                raise ValueError
            self.emu.mem_write(address, data)
            self._reply(b"OK")
        except Exception:
            self._reply(b"E01")

    # ------------------------------------------------------------------
    # XML and process metadata

    def _handle_xfer(self, payload: bytes) -> bytes | None:
        # qXfer packets have the form:
        # qXfer:<object>:<operation>:<annex>:<offset>,<length>
        qxfer_prefix = b"qXfer:"
        try:
            if not payload.startswith(qxfer_prefix):
                raise ValueError
            object_name, operation, annex, position = payload.removeprefix(qxfer_prefix).split(b":", 3)
            if operation != b"read":
                return None
            offset_text, length_text = position.split(b",", 1)
            offset, requested = int(offset_text, 16), int(length_text, 16)
            if offset < 0 or requested <= 0:
                raise ValueError
        except (ValueError, TypeError):
            return b"E01"

        if object_name == b"features" and annex == b"target.xml":
            data = self._target_xml().encode()
        elif object_name == b"libraries" and not annex:
            data = self._library_xml().encode()
        elif object_name == b"exec-file":
            data = self._executable_path().encode()
        elif object_name == b"threads" and not annex:
            data = b'<threads><thread id="1" name="main"/></threads>'
        elif object_name == b"memory-map" and not annex:
            data = self._memory_map_xml().encode()
        else:
            return None

        if offset >= len(data):
            return b"l"
        # Leave one byte for the m/l marker, and half of the rest, because the escapes of ``_reply``
        # can double the size.
        chunk = data[offset : offset + min(requested, (_PACKET_SIZE - 1) // 2)]
        marker = b"l" if offset + len(chunk) >= len(data) else b"m"
        return marker + chunk

    def _target_xml(self) -> str:
        architecture = "i386:x86-64" if self.emu.get_arch() == arch.ARCH_AMD64 else "i386"
        core_parts = []
        for reg in self._registers:
            if reg.group == "vector":
                continue
            attrs = f'name="{reg.name}" bitsize="{reg.size * 8}"'
            if reg.name.startswith("st"):
                attrs += ' type="i387_ext" group="float"'
            elif reg.group:
                attrs += f' group="{reg.group}"'
            core_parts.append(f"<reg {attrs}/>")
        core = "".join(core_parts)

        vector_types = (
            '<vector id="v4f" type="ieee_single" count="4"/>'
            '<vector id="v2d" type="ieee_double" count="2"/>'
            '<vector id="v16i8" type="int8" count="16"/>'
            '<vector id="v8i16" type="int16" count="8"/>'
            '<vector id="v4i32" type="int32" count="4"/>'
            '<vector id="v2i64" type="int64" count="2"/>'
            '<union id="vec128"><field name="v4_float" type="v4f"/>'
            '<field name="v2_double" type="v2d"/><field name="v16_int8" type="v16i8"/>'
            '<field name="v8_int16" type="v8i16"/><field name="v4_int32" type="v4i32"/>'
            '<field name="v2_int64" type="v2i64"/><field name="uint128" type="uint128"/></union>'
        )
        vectors = "".join(
            f'<reg name="{reg.name}" bitsize="{reg.size * 8}" '
            f'type="{"vec128" if reg.name.startswith("xmm") else "int"}" group="vector"/>'
            for reg in self._registers
            if reg.group == "vector"
        )
        return (
            '<?xml version="1.0"?><target>'
            f"<architecture>{architecture}</architecture><osabi>Windows</osabi>"
            f'<feature name="org.gnu.gdb.i386.core">{core}</feature>'
            f'<feature name="org.gnu.gdb.i386.sse">{vector_types}{vectors}</feature></target>'
        )

    def _library_xml(self) -> str:
        lines = ['<library-list version="1.0">']
        for module in list(self.emu.modules):
            path = str(getattr(module, "emu_path", "") or getattr(module, "path", ""))
            base = getattr(module, "base", None)
            if path and isinstance(base, int):
                lines.append(
                    f'<library name="{html.escape(path, quote=True)}">'
                    f'<segment address="0x{base + 0x1000:x}"/></library>'
                )
        lines.append("</library-list>")
        return "\n".join(lines)

    def _memory_map_xml(self) -> str:
        lines = ["<memory-map>"]
        if self.emu.emu_eng is not None:
            for begin, end, perms in self.emu.emu_eng.mem_regions():
                # The memory-map DTD of GDB has no permissions attribute. IDA shows RAM as RWX and ROM
                # as RX, so a writable region is RAM and the other regions are ROM.
                memory_type = "ram" if perms & 2 else "rom"
                lines.append(f'<memory type="{memory_type}" start="0x{begin:x}" length="0x{end - begin + 1:x}"/>')
        lines.append("</memory-map>")
        return "".join(lines)

    def _executable_path(self) -> str:
        run = getattr(self.emu, "curr_run", None)
        start = getattr(run, "start_addr", None)
        if isinstance(start, int):
            module = self.emu.get_mod_from_addr(start)
            if module is not None:
                return str(getattr(module, "emu_path", ""))
        modules = list(self.emu.modules)
        return str(getattr(modules[0], "emu_path", "")) if modules else ""

    def _teb_address(self) -> int:
        thread = getattr(self.emu, "curr_thread", None)
        teb = getattr(thread, "teb", None)
        return int(getattr(teb, "address", 0) or 0)

    def _stop_reply(self, reason: StopReason) -> bytes:
        reply = f"T{reason.signal:02x}thread:1;".encode("ascii")
        for index, register in enumerate(self._registers):
            if register.name[1:] in ("bp", "sp", "ip"):
                reply += f"{index:02x}:{self._read_register_value(index).hex()};".encode("ascii")
        if reason.kind == "api":
            reply += f"api:{reason.detail};".encode("ascii")
        elif reason.kind in ("entered", "newcode", "syscall_entry"):
            reply += f"{reason.kind}:{reason.address:x};".encode("ascii")
        if reason.kind in ("swbreak", "hwbreak"):
            reply += reason.kind.encode("ascii") + b":;"
        elif reason.kind in ("watch", "rwatch", "awatch") and reason.address is not None:
            reply += f"{reason.kind}:{reason.address:x};".encode("ascii")
        # The server keeps a library change as a flag and not as a stop kind. So one stop reply can
        # report it with another stop reason, and one ``library`` stop can cover a module and the
        # modules that it loads.
        with self._state_lock:
            library_list_changed = self._library_list_changed
            self._library_list_changed = False
        if library_list_changed:
            reply += b"library:;"
        return reply

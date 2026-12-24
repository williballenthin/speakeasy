"""
Watch where the guest runs code: entries into ranges of code, and code that changed since it ran.

The pages of the ranges that the guest is not in have no execute permission in Unicorn, so an entry is a fetch fault. A
fault costs as much as some hundred block hooks, so a group that the guest enters often gets a block hook instead.
Unicorn translates changed code again, and calls a hook at each translation.
"""

from __future__ import annotations

import bisect
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

import unicorn as uc

from speakeasy import common
from speakeasy.winenv.arch import PAGE_SIZE

TICK = 16
START_SIZE = 16
MAX_REGION_SIZE = 1 << 28
MAX_FAULTS = 64


@dataclass
class CodeEntry:
    address: int
    time: int
    count: int = 1


@dataclass
class CodeRange:
    begin: int
    end: int
    group: int
    is_stop: bool
    conditions: tuple[bytes, ...] = ()
    entries: dict[int | None, CodeEntry] = field(default_factory=dict)


def _extend(value: int, bits: int, signed: bool) -> int:
    value &= (1 << bits) - 1
    return value - (1 << bits) if signed and value >> (bits - 1) else value


def _divide(left: int, right: int) -> int:
    quotient = abs(left) // abs(right)
    return quotient if (left < 0) == (right < 0) else -quotient


def _signed(value: int) -> int:
    return _extend(value, 64, True)


_BINARY: dict[int, Callable[[int, int], int]] = {
    0x02: lambda a, b: a + b,
    0x03: lambda a, b: a - b,
    0x04: lambda a, b: a * b,
    0x05: lambda a, b: _divide(_signed(a), _signed(b)),
    0x06: lambda a, b: a // b,
    0x07: lambda a, b: _signed(a) - _signed(b) * _divide(_signed(a), _signed(b)),
    0x08: lambda a, b: a % b,
    0x09: lambda a, b: a << b if b < 64 else 0,
    0x0A: lambda a, b: _signed(a) >> min(b, 63),
    0x0B: lambda a, b: a >> b if b < 64 else 0,
    0x0F: lambda a, b: a & b,
    0x10: lambda a, b: a | b,
    0x11: lambda a, b: a ^ b,
    0x13: lambda a, b: a == b,
    0x14: lambda a, b: _signed(a) < _signed(b),
    0x15: lambda a, b: a < b,
}


def evaluate(
    code: bytes,
    read_register: Callable[[int], int],
    read_memory: Callable[[int, int], bytes],
    read_variable: Callable[[int], int],
) -> int:
    """
    Evaluate an expression in the bytecode of GDB's agent.

    Raises:
        Exception: if the expression is not valid, or if it reads memory that is not mapped.
    """
    stack: list[int] = []
    position = 0

    def operand(size: int) -> int:
        nonlocal position
        value = int.from_bytes(code[position : position + size], "big")
        position += size
        return value

    for _ in range(10_000):
        operation = code[position]
        position += 1
        if operation in _BINARY:
            right, left = stack.pop(), stack.pop()
            stack.append(int(_BINARY[operation](left, right)) & 0xFFFFFFFFFFFFFFFF)
        elif operation == 0x0E:
            stack.append(int(stack.pop() == 0))
        elif operation == 0x12:
            stack.append(~stack.pop() & 0xFFFFFFFFFFFFFFFF)
        elif operation in (0x16, 0x2A):
            bits = operand(1)
            stack.append(_extend(stack.pop(), bits, operation == 0x16) & 0xFFFFFFFFFFFFFFFF)
        elif 0x17 <= operation <= 0x1A:
            stack.append(int.from_bytes(read_memory(stack.pop(), 1 << (operation - 0x17)), "little"))
        elif operation in (0x20, 0x21):
            target = operand(2)
            if operation == 0x21 or stack.pop():
                position = target
        elif 0x22 <= operation <= 0x25:
            stack.append(operand(1 << (operation - 0x22)))
        elif operation == 0x26:
            stack.append(read_register(operand(2)))
        elif operation == 0x27:
            return stack.pop()
        elif operation == 0x28:
            stack.append(stack[-1])
        elif operation == 0x29:
            stack.pop()
        elif operation == 0x2B:
            stack[-2:] = [stack[-1], stack[-2]]
        elif operation == 0x2C:
            stack.append(read_variable(operand(2)))
        elif operation == 0x32:
            stack.append(stack[-1 - operand(1)])
        elif operation == 0x33:
            stack[-3:] = [stack[-1], stack[-3], stack[-2]]
        else:
            raise ValueError(f"unknown operation {operation:#x}")
    raise ValueError("the expression does not end")


class CodeWatch:
    """The code ranges and the known code of one emulation."""

    def __init__(self, engine: Any, on_entry: Callable[[int, CodeRange], None]):
        self._engine = engine
        self._on_entry = on_entry
        self._faults: dict[int, int] = {}
        # The group of each page with a block hook, and the handles of the block hooks by their ranges.
        self._hooked_pages: dict[int, int] = {}
        # The range of a step, and the regions outside it where a step started, which are modules with APIs.
        self.step_range: tuple[int, int] | None = None
        self._open_regions: set[tuple[int, int]] = set()
        self._block_hooks: dict[tuple[int, int], int] = {}
        self.time = 0
        self._event_block: int | None = None
        self.ranges: list[CodeRange] = []
        self._begins: list[int] = []
        self._group: int | None = None
        self._known: dict[int, bytes] = {}
        self._translation_hook: Any = None
        self._on_new_code: Callable[[int], None] | None = None
        self.new_code: list[CodeEntry] = []

    def tick(self, block: int | None = None) -> int:
        """Get the time of an event. The entry to ``block`` and its new code are one event."""
        if block is None or block != self._event_block:
            self.time += TICK
        self._event_block = block
        return self.time

    # ------------------------------------------------------------------
    # Code ranges

    def set_ranges(self, ranges: list[CodeRange]) -> None:
        """Replace the ranges. A range takes over the entries that have their last address in it."""
        entries = [(source, entry) for r in self.ranges for source, entry in r.entries.items()]
        self.ranges = sorted(ranges, key=lambda r: r.begin)
        self._begins = [r.begin for r in self.ranges]
        for source, entry in entries:
            r = self._find(entry.address)
            if r is None:
                continue
            other = r.entries.get(source)
            if other is None:
                r.entries[source] = entry
            else:
                last = max(entry, other, key=lambda e: e.time)
                r.entries[source] = CodeEntry(last.address, last.time, entry.count + other.count)
        self._hook_frequent_groups()
        self._block_other_groups()

    def _find(self, address: int) -> CodeRange | None:
        i = bisect.bisect_right(self._begins, address) - 1
        return self.ranges[i] if i >= 0 and address <= self.ranges[i].end else None

    def _get_pages(self, has_group: Callable[[int], bool]) -> list[tuple[int, int]]:
        """Get the page ranges of the groups for which ``has_group`` is true, with inclusive ends."""
        merged: list[tuple[int, int]] = []
        for r in self.ranges:
            if not has_group(r.group):
                continue
            begin, end = r.begin & ~(PAGE_SIZE - 1), r.end | (PAGE_SIZE - 1)
            if merged and begin <= merged[-1][1] + 1:
                merged[-1] = (merged[-1][0], max(end, merged[-1][1]))
            else:
                merged.append((begin, end))
        return merged

    def _is_frequent(self, group: int) -> bool:
        return self._faults.get(group, 0) >= MAX_FAULTS

    def _block_other_groups(self) -> None:
        self._engine.set_blocked_code(
            self._get_pages(lambda group: group != self._group and not self._is_frequent(group))
        )

    def step_in_range(self, begin: int, end: int, pc: int) -> None:
        """
        Let only the pages from ``begin`` to ``end`` (exclusive) run. A fetch from other code is a fetch fault.

        A step can start at an API outside the range, so the region of ``pc`` can run too.
        """
        region = None
        if not begin <= pc < end:
            region = next(((low, high) for low, high, _ in self._engine.mem_regions() if low <= pc <= high), None)
        if self.step_range == (begin, end) and (region is None or region in self._open_regions):
            return
        self.step_range = (begin, end)
        if region is not None:
            self._open_regions.add(region)
        blocked, at = [], 0
        for low, high in sorted({(begin & ~(PAGE_SIZE - 1), (end - 1) | (PAGE_SIZE - 1)), *self._open_regions}):
            if at < low:
                blocked.append((at, low - 1))
            at = max(at, high + 1)
        self._engine.set_blocked_code([*blocked, (at, (1 << 64) - 1)])

    def end_step(self) -> None:
        if self.step_range is not None:
            self.step_range = None
            self._block_other_groups()

    def _hook_frequent_groups(self) -> None:
        self._hooked_pages = {
            page: r.group
            for r in self.ranges
            if self._is_frequent(r.group)
            for page in range(r.begin // PAGE_SIZE, r.end // PAGE_SIZE + 1)
        }
        wanted = set(self._get_pages(self._is_frequent))
        for key in self._block_hooks.keys() - wanted:
            self._engine.hook_remove(self._block_hooks.pop(key))
        for begin, end in wanted - self._block_hooks.keys():
            self._block_hooks[(begin, end)] = self._engine.hook_add(
                htype=common.HOOK_BLOCK, cb=self._on_block, begin=begin, end=end
            )
            self._engine.invalidate_translations(begin, end + 1)

    def _on_block(self, _uc: Any, address: int, _size: int, _data: Any) -> None:
        group = self._hooked_pages.get(address >> 12)
        if group is not None and group != self._group:
            entered = self._record_entry(address)
            if entered is not None:
                self._on_entry(address, entered)

    def enter(self, address: int) -> None:
        """Record an entry at ``address`` after a fetch fault, and let the group of its range run."""
        entered = self._record_entry(address)
        assert self._group is not None
        self._faults[self._group] = self._faults.get(self._group, 0) + 1
        if self._faults[self._group] == MAX_FAULTS:
            self._hook_frequent_groups()
        self._block_other_groups()
        if entered is not None:
            self._on_entry(address, entered)

    def _record_entry(self, address: int) -> CodeRange | None:
        r = self._find(address)
        if r is None:
            # The page has the end of a range, and code after it.
            r = self._find(address & ~(PAGE_SIZE - 1)) or self._find(address | (PAGE_SIZE - 1))
        assert r is not None
        source, self._group = self._group, r.group
        if source == r.group:
            return None
        count = r.entries[source].count if source in r.entries else 0
        r.entries[source] = CodeEntry(address, self.tick(address), count + 1)
        return r

    # ------------------------------------------------------------------
    # New code

    def track_new_code(self, on_new_code: Callable[[int], None] | None) -> None:
        """Call ``on_new_code`` with the address before the guest runs code that changed. ``None`` ends this."""
        if on_new_code is not None and self._translation_hook is None:
            for begin, end, _ in self._engine.mem_regions():
                if end - begin < MAX_REGION_SIZE:
                    data = bytes(self._engine.mem_read(begin, end - begin + 1))
                    for offset in range(0, len(data), PAGE_SIZE):
                        self._known[begin + offset] = data[offset : offset + PAGE_SIZE]
            self._translation_hook = self._engine.emu.hook_add(uc.UC_HOOK_EDGE_GENERATED, self._on_translation)
        elif on_new_code is None and self._translation_hook is not None:
            self._engine.emu.hook_del(self._translation_hook)
            self._translation_hook = None
            self._known.clear()
        self._on_new_code = on_new_code

    def _on_translation(self, _uc: Any, block: Any, _previous: Any, _data: Any) -> None:
        self.check_code(block.pc, block.size)

    def check_code(self, address: int, size: int = START_SIZE) -> bool:
        """Record the code at ``address`` if it is not the known code. Return whether it is new."""
        if self._on_new_code is None:
            return False
        is_new = False
        page = address & ~(PAGE_SIZE - 1)
        while page < address + size:
            try:
                data = bytes(self._engine.mem_read(page, PAGE_SIZE))
            except uc.UcError:
                break
            begin, end = max(address - page, 0), min(address + size - page, PAGE_SIZE)
            known = self._known.get(page)
            if known is None or known[begin:end] != data[begin:end]:
                self._known[page] = data
                is_new = True
            page += PAGE_SIZE
        if is_new:
            self.new_code.append(CodeEntry(address, self.tick(address)))
            self._on_new_code(address)
        return is_new

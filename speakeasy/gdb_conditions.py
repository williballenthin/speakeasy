"""
The conditions of breakpoints: expressions in the bytecode of GDB's agent.

GDB sends the bytecode with a breakpoint, and the server evaluates it at each hit, so a hit whose condition is false
costs no round trip to the client. The appendix "The GDB Agent Expression Mechanism" of the GDB manual describes the
bytecode.
"""

from __future__ import annotations

from collections.abc import Callable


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
        elif operation == 0x32:
            stack.append(stack[-1 - operand(1)])
        elif operation == 0x33:
            stack[-3:] = [stack[-1], stack[-3], stack[-2]]
        else:
            raise ValueError(f"unknown operation {operation:#x}")
    raise ValueError("the expression does not end")

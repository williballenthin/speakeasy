//! The conditions of breakpoints: expressions in the bytecode of GDB's agent.
//!
//! GDB sends the bytecode with a breakpoint, and the server evaluates it at each hit. So a hit whose condition is false
//! costs no round trip to the client. The appendix "The GDB Agent Expression Mechanism" of the GDB manual describes the
//! bytecode.

const MAX_STEPS: usize = 10_000;

/// Where a condition gets its values.
pub trait ValueSource {
    fn read_register(&self, index: u16) -> Option<u64>;

    /// Get the value of a trace state variable.
    fn read_variable(&self, index: u16) -> Option<u64>;

    fn read_memory(&mut self, address: u64, size: usize) -> Option<Vec<u8>>;
}

fn read_operand(code: &[u8], position: &mut usize, size: usize) -> Option<u64> {
    let bytes = code.get(*position..*position + size)?;
    *position += size;
    Some(bytes.iter().fold(0, |value, byte| value << 8 | u64::from(*byte)))
}

/// Extend the lowest `bits` bits of a value to 64 bits.
fn extend(value: u64, bits: u64, is_signed: bool) -> u64 {
    if bits == 0 || bits >= 64 {
        return value;
    }
    let shift = 64 - bits;
    if is_signed { ((value << shift) as i64 >> shift) as u64 } else { value << shift >> shift }
}

fn apply_binary(operation: u8, left: u64, right: u64) -> Option<u64> {
    let (signed_left, signed_right) = (left as i64, right as i64);
    Some(match operation {
        0x02 => left.wrapping_add(right),
        0x03 => left.wrapping_sub(right),
        0x04 => left.wrapping_mul(right),
        0x05 => signed_left.checked_div(signed_right)? as u64,
        0x06 => left.checked_div(right)?,
        0x07 => signed_left.checked_rem(signed_right)? as u64,
        0x08 => left.checked_rem(right)?,
        0x09 => left.checked_shl(right as u32).unwrap_or(0),
        0x0A => (signed_left >> right.min(63)) as u64,
        0x0B => left.checked_shr(right as u32).unwrap_or(0),
        0x0F => left & right,
        0x10 => left | right,
        0x11 => left ^ right,
        0x13 => (left == right).into(),
        0x14 => (signed_left < signed_right).into(),
        0x15 => (left < right).into(),
        _ => return None,
    })
}

/// Evaluate an expression. Return `None` if it is not valid, or if it reads memory that is not mapped.
pub fn evaluate(code: &[u8], source: &mut impl ValueSource) -> Option<u64> {
    let mut stack: Vec<u64> = Vec::new();
    let mut position = 0;
    for _ in 0..MAX_STEPS {
        let operation = *code.get(position)?;
        position += 1;
        match operation {
            0x02..=0x0B | 0x0F..=0x11 | 0x13..=0x15 => {
                let (right, left) = (stack.pop()?, stack.pop()?);
                stack.push(apply_binary(operation, left, right)?);
            }
            0x0E => {
                let value = stack.pop()?;
                stack.push((value == 0).into());
            }
            0x12 => {
                let value = stack.pop()?;
                stack.push(!value);
            }
            0x16 | 0x2A => {
                let bits = read_operand(code, &mut position, 1)?;
                let value = stack.pop()?;
                stack.push(extend(value, bits, operation == 0x16));
            }
            0x17..=0x1A => {
                let data = source.read_memory(stack.pop()?, 1 << (operation - 0x17))?;
                stack.push(data.iter().rev().fold(0, |value, byte| value << 8 | u64::from(*byte)));
            }
            0x20 | 0x21 => {
                let target = read_operand(code, &mut position, 2)? as usize;
                if operation == 0x21 || stack.pop()? != 0 {
                    position = target;
                }
            }
            0x22..=0x25 => stack.push(read_operand(code, &mut position, 1 << (operation - 0x22))?),
            0x26 => {
                let index = read_operand(code, &mut position, 2)? as u16;
                stack.push(source.read_register(index)?);
            }
            0x27 => return stack.pop(),
            0x28 => stack.push(*stack.last()?),
            0x29 => {
                stack.pop()?;
            }
            0x2B => {
                let (right, left) = (stack.pop()?, stack.pop()?);
                stack.extend([right, left]);
            }
            0x2C => {
                let index = read_operand(code, &mut position, 2)? as u16;
                stack.push(source.read_variable(index)?);
            }
            0x32 => {
                let depth = read_operand(code, &mut position, 1)? as usize;
                stack.push(*stack.get(stack.len().checked_sub(depth + 1)?)?);
            }
            0x33 => {
                let (top, middle, bottom) = (stack.pop()?, stack.pop()?, stack.pop()?);
                stack.extend([top, bottom, middle]);
            }
            _ => return None,
        }
    }
    None
}

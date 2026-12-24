//! The file format of a compiled SLEIGH specification.
//!
//! The build script compiles the specifications of `deps/open_sleigh` and writes them in this format, because the
//! compilation takes much longer than the start of an emulation. An integer is in LEB128 format, a list starts with
//! its length, and an enum starts with the number of its variant.
use std::{collections::HashMap, hash::Hash};

use pcode::{BranchHint, Op, VarNode};
use sleigh_parse::ast::{ConstraintCmp, Ident, PatternOp};
use sleigh_runtime::{
    AttachmentIndex, Constructor, ContextField, ContextModValue, DebugInfo, DecodeAction,
    DisasmConstantValue, DisplaySegment, EvalKind, Field, GlobalSetAddr, NamedRegister, RegisterAlias,
    RegisterAttachment, RegisterInfo, SleighData, Table, Token,
    expr::PatternExprOp,
    matcher::{Constraint, ConstraintOperand, MatchCase, Pattern, SequentialMatcher},
    semantics::{Export, Local, PcodeTmp, SemanticAction, Value},
};

/// A value that can be in the file.
pub trait Encoded: Sized {
    fn encode(&self, out: &mut Vec<u8>);

    /// Decode the value at the start of `data`, and move `data` after it. The data must come from `encode`.
    fn decode(data: &mut &[u8]) -> Self;
}

impl Encoded for u64 {
    fn encode(&self, out: &mut Vec<u8>) {
        let mut rest = *self;
        while rest >= 0x80 {
            out.push(rest as u8 | 0x80);
            rest >>= 7;
        }
        out.push(rest as u8);
    }

    fn decode(data: &mut &[u8]) -> Self {
        // Most integers have one byte.
        if let [byte @ ..0x80, rest @ ..] = *data {
            *data = rest;
            return u64::from(*byte);
        }
        let mut value = 0;
        for (i, byte) in data.iter().enumerate() {
            value |= ((byte & 0x7F) as u64) << (7 * i);
            if byte & 0x80 == 0 {
                *data = &data[i + 1..];
                return value;
            }
        }
        panic!("the data ends in an integer");
    }
}

macro_rules! integers {
    ($($ty:ty),*) => { $(
        impl Encoded for $ty {
            fn encode(&self, out: &mut Vec<u8>) {
                (*self as u64).encode(out);
            }

            fn decode(data: &mut &[u8]) -> Self {
                u64::decode(data) as Self
            }
        }
    )* };
}

integers!(u8, u16, u32, usize, i16, i64);

impl Encoded for bool {
    fn encode(&self, out: &mut Vec<u8>) {
        out.push(*self as u8);
    }

    fn decode(data: &mut &[u8]) -> Self {
        u8::decode(data) != 0
    }
}

impl Encoded for String {
    fn encode(&self, out: &mut Vec<u8>) {
        self.len().encode(out);
        out.extend_from_slice(self.as_bytes());
    }

    fn decode(data: &mut &[u8]) -> Self {
        let length = usize::decode(data);
        let (text, rest) = data.split_at(length);
        *data = rest;
        std::str::from_utf8(text).expect("the text is UTF-8").to_owned()
    }
}

impl<T: Encoded> Encoded for Option<T> {
    fn encode(&self, out: &mut Vec<u8>) {
        self.is_some().encode(out);
        if let Some(value) = self {
            value.encode(out);
        }
    }

    fn decode(data: &mut &[u8]) -> Self {
        bool::decode(data).then(|| T::decode(data))
    }
}

impl<T: Encoded> Encoded for Vec<T> {
    fn encode(&self, out: &mut Vec<u8>) {
        self.len().encode(out);
        self.iter().for_each(|value| value.encode(out));
    }

    fn decode(data: &mut &[u8]) -> Self {
        (0..usize::decode(data)).map(|_| T::decode(data)).collect()
    }
}

impl<K: Encoded + Eq + Hash + Ord, V: Encoded> Encoded for HashMap<K, V> {
    fn encode(&self, out: &mut Vec<u8>) {
        let mut entries: Vec<_> = self.iter().collect();
        entries.sort_by_key(|(key, _)| *key);
        entries.len().encode(out);
        for (key, value) in entries {
            key.encode(out);
            value.encode(out);
        }
    }

    fn decode(data: &mut &[u8]) -> Self {
        (0..usize::decode(data)).map(|_| Encoded::decode(data)).collect()
    }
}

impl<A: Encoded, B: Encoded> Encoded for (A, B) {
    fn encode(&self, out: &mut Vec<u8>) {
        self.0.encode(out);
        self.1.encode(out);
    }

    fn decode(data: &mut &[u8]) -> Self {
        (A::decode(data), B::decode(data))
    }
}

/// Encode the fields of a struct in this order.
macro_rules! structs {
    ($($ty:ident { $($field:ident),* })*) => { $(
        impl Encoded for $ty {
            fn encode(&self, out: &mut Vec<u8>) {
                $( self.$field.encode(out); )*
            }

            fn decode(data: &mut &[u8]) -> Self {
                $( let $field = Encoded::decode(data); )*
                Self { $($field),* }
            }
        }
    )* };
}

/// Encode the number and the values of a variant.
macro_rules! enums {
    ($($ty:ty {
        $($number:literal: $variant:ident $(($($item:ident),*))? $({ $($field:ident),* })?,)*
    })*) => { $(
        impl Encoded for $ty {
            fn encode(&self, out: &mut Vec<u8>) {
                match self {
                    $( Self::$variant $(($($item),*))? $({ $($field),* })? => {
                        out.push($number);
                        $( $( $item.encode(out); )* )?
                        $( $( $field.encode(out); )* )?
                    } )*
                    #[allow(unreachable_patterns)]
                    _ => panic!("the compiler of the specification does not give this variant"),
                }
            }

            fn decode(data: &mut &[u8]) -> Self {
                match u8::decode(data) {
                    $( $number => {
                        $( $( let $item = Encoded::decode(data); )* )?
                        $( $( let $field = Encoded::decode(data); )* )?
                        Self::$variant $(($($item),*))? $({ $($field),* })?
                    } )*
                    number => panic!("unknown variant {number}"),
                }
            }
        }
    )* };
}

structs! {
    Token { big_endian, offset, size }
    Field { offset, num_bits, signed, hex, attached }
    ContextField { field, flow }
    Table { matcher }
    Constructor {
        table, mnemonic, decode_actions, post_decode_actions, display, fields, semantics, delay_slot, subtables, export,
        temporaries, num_labels
    }
    RegisterAlias { offset, size, name }
    RegisterInfo { name, size, offset, aliases }
    RegisterAttachment { name, offset }
    SequentialMatcher { cases, token_size }
    MatchCase { constructor, rank, token, context, constraints }
    Pattern { bits, mask }
    Value { local, offset, size }
    PcodeTmp { name, size }
    VarNode { id, offset, size }
    SleighData {
        strings, subtables, matchers, context_fields, context_field_mapping, constructors, fields, decode_actions,
        context_disasm_expr, post_decode_actions, disasm_exprs, display_segments, semantics, temporaries, attachments,
        attached_names, attached_registers, attached_values, user_ops, named_registers, register_name_mapping,
        registers, register_mapping, debug_info, default_space_size, alignment, big_endian
    }
    Language { sleigh, context, program_counter, stack_pointer }
}

enums! {
    EvalKind {
        0: ContextField(field),
        1: TokenField(token, field),
    }
    GlobalSetAddr {
        0: InstStart,
        1: InstNext,
        2: Subtable(index),
    }
    DecodeAction {
        0: ModifyContext(field, range),
        1: SaveContext(field, address),
        2: Eval(index, kind),
        3: Subtable(index, table),
        4: NextToken(size),
        5: GroupStart,
        6: GroupEnd,
        7: ExpandStart,
        8: ExpandEnd,
    }
    DisplaySegment {
        0: Literal(text),
        1: Field(index),
        2: Subtable(index),
    }
    AttachmentIndex {
        0: Register(range, size),
        1: Name(range),
        2: Value(range),
    }
    ContextModValue {
        0: TokenField(token, field),
        1: ContextField(field),
        2: InstStart,
        3: InstNext,
        4: Subtable(index),
    }
    DisasmConstantValue {
        0: LocalField(index),
        1: ContextField(field),
        2: InstStart,
        3: InstNext,
    }
    PatternExprOp<ContextModValue> {
        0: Value(value),
        1: Constant(value),
        2: Not,
        3: Negate,
        4: Op(op),
    }
    PatternExprOp<DisasmConstantValue> {
        0: Value(value),
        1: Constant(value),
        2: Not,
        3: Negate,
        4: Op(op),
    }
    PatternExprOp<Field> {
        0: Value(value),
        1: Constant(value),
        2: Not,
        3: Negate,
        4: Op(op),
    }
    PatternOp {
        0: Add,
        1: Sub,
        2: Mult,
        3: Div,
        4: IntLeft,
        5: IntRight,
        6: And,
        7: Or,
        8: Xor,
    }
    ConstraintCmp {
        0: Equal,
        1: NotEqual,
        2: Less,
        3: LessOrEqual,
        4: Greater,
        5: GreaterOrEqual,
    }
    ConstraintOperand {
        0: Constant(value),
        1: Field(field),
        2: Expr(ops),
    }
    Constraint {
        0: Token { token, field, cmp, operand },
        1: Context { field, cmp, operand },
    }
    SemanticAction {
        0: Op { op, inputs, output },
        1: AddressOf { output, base },
        2: LoadRegister { pointer, output, size },
        3: StoreRegister { pointer, value, size },
        4: DelaySlot,
        5: Build(index),
    }
    Export {
        0: Value(value),
        1: RamRef(value, size),
        2: RegisterRef(value, size),
    }
    Local {
        0: InstStart,
        1: InstNext,
        2: Register(index),
        3: Field(index),
        4: Subtable(index),
        5: SubtableRef(index),
        6: PcodeTmp(index),
        7: Constant(value),
    }
    BranchHint {
        0: Jump,
        1: Call,
        2: Return,
    }
    Op {
        0: Copy,
        1: Select(register),
        2: Subpiece(offset),
        3: ZeroExtend,
        4: SignExtend,
        5: IntToFloat,
        6: UintToFloat,
        7: FloatToFloat,
        8: FloatToInt,
        9: IntAdd,
        10: IntSub,
        11: IntXor,
        12: IntOr,
        13: IntAnd,
        14: IntMul,
        15: IntDiv,
        16: IntSignedDiv,
        17: IntRem,
        18: IntSignedRem,
        19: IntLeft,
        20: IntRotateLeft,
        21: IntRight,
        22: IntSignedRight,
        23: IntRotateRight,
        24: IntEqual,
        25: IntNotEqual,
        26: IntLess,
        27: IntSignedLess,
        28: IntLessEqual,
        29: IntSignedLessEqual,
        30: IntCarry,
        31: IntSignedCarry,
        32: IntSignedBorrow,
        33: IntNot,
        34: IntNegate,
        35: IntCountOnes,
        36: IntCountLeadingZeroes,
        37: BoolAnd,
        38: BoolOr,
        39: BoolXor,
        40: BoolNot,
        41: FloatAdd,
        42: FloatSub,
        43: FloatMul,
        44: FloatDiv,
        45: FloatNegate,
        46: FloatAbs,
        47: FloatSqrt,
        48: FloatCeil,
        49: FloatFloor,
        50: FloatRound,
        51: FloatIsNan,
        52: FloatEqual,
        53: FloatNotEqual,
        54: FloatLess,
        55: FloatLessEqual,
        56: Load(space),
        57: Store(space),
        58: Branch(hint),
        59: PcodeBranch(label),
        60: PcodeLabel(label),
        61: MultiEqual,
        62: Indirect,
        63: Arg(index),
        64: PcodeOp(operation),
        65: Hook(hook),
        66: HookIf(hook),
        67: TracerLoad(store),
        68: TracerStore(store),
        69: Exception,
        70: InstructionMarker,
        71: Invalid,
    }
}

impl Encoded for Ident {
    fn encode(&self, out: &mut Vec<u8>) {
        self.0.encode(out);
    }

    fn decode(data: &mut &[u8]) -> Self {
        Self(Encoded::decode(data))
    }
}

impl Encoded for NamedRegister {
    fn encode(&self, out: &mut Vec<u8>) {
        self.name.encode(out);
        self.offset.encode(out);
        self.get_raw_var().encode(out);
    }

    fn decode(data: &mut &[u8]) -> Self {
        Self::new(Encoded::decode(data), Encoded::decode(data), Encoded::decode(data))
    }
}

/// The lines of the constructors are not in the file, because only messages for the authors of a specification use
/// them.
impl Encoded for DebugInfo {
    fn encode(&self, out: &mut Vec<u8>) {
        self.subtable_names.encode(out);
    }

    fn decode(data: &mut &[u8]) -> Self {
        Self { subtable_names: Encoded::decode(data), constructors: Vec::new() }
    }
}

/// A compiled specification, and what the engine needs from the processor specification.
pub struct Language {
    pub sleigh: SleighData,
    /// The value of the context register at the start.
    pub context: u64,
    pub program_counter: String,
    pub stack_pointer: String,
}

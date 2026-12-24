//! C structs in guest memory.
//!
//! `emu_struct!` declares a struct with the fields of the C struct, in order. The layout is the one of MSVC for the
//! pointer size of the instance:
//!
//! ```ignore
//! emu_struct! {
//!     pub struct UNICODE_STRING {
//!         Length: u16,
//!         MaximumLength: u16,
//!         Buffer: Ptr,
//!     }
//! }
//!
//! let mut string = UNICODE_STRING::new(emu.get_ptr_size());
//! string.Length = 4;
//! emu.mem_write(address, &string.get_bytes())?;
//! ```
//!
//! A field type is an integer or float type, `Ptr` (a `u64` in the instance), another `emu_struct!` type, `[T; N]` or
//! `Array<T>` (both a `Vec` in the instance). The length of an `Array` comes from an expression after `=`, which can
//! use the parameters of the struct:
//!
//! ```ignore
//! emu_struct! {
//!     pub struct DISPLAY_DEVICE(width: usize) {
//!         cb: u32,
//!         DeviceName: Array<u8> = 32 * width,
//!     }
//! }
//! ```
//!
//! `for ptr_size` after the name gives the expressions the pointer size of the instance. `pack(1)` sets the pack of
//! the struct for all pointer sizes:
//!
//! ```ignore
//! emu_struct! {
//!     pub struct DEVICE_OBJECT for ptr_size {
//!         Reserved: Ptr,
//!         Padding: Array<u8> = if ptr_size == 8 { 8 } else { 0 },
//!     }
//!
//!     pub struct USB_ENDPOINT_DESCRIPTOR pack(1) {
//!         wMaxPacketSize: u16,
//!         bInterval: u8,
//!     }
//! }
//! ```
use std::{fmt::Debug, marker::PhantomData};

/// How a field type is laid out in guest memory.
pub trait Layout {
    /// The type of the field in the Rust struct.
    type Value: Clone + Debug + PartialEq;

    fn create(ptr_size: usize) -> Self::Value;
    fn size(value: &Self::Value, ptr_size: usize) -> usize;
    /// Get the alignment of the type, before the pack of the struct that contains it.
    fn align(ptr_size: usize) -> usize;
    /// Write the value to `out`, which has the size of the value.
    fn write(value: &Self::Value, ptr_size: usize, out: &mut [u8]);
    /// Read the value from `data`, which has the size of the value.
    fn read(value: &mut Self::Value, ptr_size: usize, data: &[u8]);
    /// Set the number of elements of an array.
    fn resize(_value: &mut Self::Value, _ptr_size: usize, _length: usize) {
        unreachable!("only an array has a length");
    }
}

macro_rules! impl_number {
    ($($type:ty)*) => {$(
        impl Layout for $type {
            type Value = $type;

            fn create(_: usize) -> $type {
                Default::default()
            }

            fn size(_: &$type, _: usize) -> usize {
                size_of::<$type>()
            }

            fn align(_: usize) -> usize {
                size_of::<$type>()
            }

            fn write(value: &$type, _: usize, out: &mut [u8]) {
                out.copy_from_slice(&value.to_le_bytes());
            }

            fn read(value: &mut $type, _: usize, data: &[u8]) {
                *value = <$type>::from_le_bytes(data.try_into().expect("the data has the size of the number"));
            }
        }
    )*};
}

impl_number!(u8 u16 u32 u64 i8 i16 i32 i64 f32 f64);

/// A pointer field. Its width is the pointer size of the struct.
pub struct Ptr;

impl Layout for Ptr {
    type Value = u64;

    fn create(_: usize) -> u64 {
        0
    }

    fn size(_: &u64, ptr_size: usize) -> usize {
        ptr_size
    }

    fn align(ptr_size: usize) -> usize {
        ptr_size
    }

    fn write(value: &u64, ptr_size: usize, out: &mut [u8]) {
        out.copy_from_slice(&value.to_le_bytes()[..ptr_size]);
    }

    fn read(value: &mut u64, ptr_size: usize, data: &[u8]) {
        let mut bytes = [0; 8];
        bytes[..ptr_size].copy_from_slice(data);
        *value = u64::from_le_bytes(bytes);
    }
}

/// An array whose length comes from a parameter of the struct.
pub struct Array<T>(PhantomData<T>);

fn write_elements<T: Layout>(values: &[T::Value], ptr_size: usize, mut out: &mut [u8]) {
    for value in values {
        let (element, rest) = out.split_at_mut(T::size(value, ptr_size));
        T::write(value, ptr_size, element);
        out = rest;
    }
}

fn read_elements<T: Layout>(values: &mut [T::Value], ptr_size: usize, mut data: &[u8]) {
    for value in values {
        let (element, rest) = data.split_at(T::size(value, ptr_size));
        T::read(value, ptr_size, element);
        data = rest;
    }
}

fn get_elements_size<T: Layout>(values: &[T::Value], ptr_size: usize) -> usize {
    values.first().map_or(0, |value| T::size(value, ptr_size)) * values.len()
}

impl<T: Layout, const N: usize> Layout for [T; N] {
    type Value = Vec<T::Value>;

    fn create(ptr_size: usize) -> Self::Value {
        vec![T::create(ptr_size); N]
    }

    fn size(value: &Self::Value, ptr_size: usize) -> usize {
        assert_eq!(value.len(), N, "the array field changed its length");
        get_elements_size::<T>(value, ptr_size)
    }

    fn align(ptr_size: usize) -> usize {
        T::align(ptr_size)
    }

    fn write(value: &Self::Value, ptr_size: usize, out: &mut [u8]) {
        write_elements::<T>(value, ptr_size, out);
    }

    fn read(value: &mut Self::Value, ptr_size: usize, data: &[u8]) {
        read_elements::<T>(value, ptr_size, data);
    }
}

impl<T: Layout> Layout for Array<T> {
    type Value = Vec<T::Value>;

    fn create(_: usize) -> Self::Value {
        Vec::new()
    }

    fn size(value: &Self::Value, ptr_size: usize) -> usize {
        get_elements_size::<T>(value, ptr_size)
    }

    fn align(ptr_size: usize) -> usize {
        T::align(ptr_size)
    }

    fn write(value: &Self::Value, ptr_size: usize, out: &mut [u8]) {
        write_elements::<T>(value, ptr_size, out);
    }

    fn read(value: &mut Self::Value, ptr_size: usize, data: &[u8]) {
        read_elements::<T>(value, ptr_size, data);
    }

    fn resize(value: &mut Self::Value, ptr_size: usize, length: usize) {
        value.resize(length, T::create(ptr_size));
    }
}

/// The offset and the size of a field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FieldLayout {
    pub name: &'static str,
    pub offset: usize,
    pub size: usize,
}

/// The operations of each struct that `emu_struct!` or `emu_union!` declares.
pub trait EmuStruct: Clone + Debug {
    /// The name of the C struct.
    const NAME: &'static str;

    fn ptr_size(&self) -> usize;
    /// Get the layout of the fields, in order.
    fn fields(&self) -> Vec<FieldLayout>;
    fn sizeof(&self) -> usize;
    fn get_bytes(&self) -> Vec<u8>;
    /// Set the fields from the start of `data`. Fields that `data` does not contain do not change.
    fn cast(&mut self, data: &[u8]);

    /// Get the offset of a field.
    fn offset_of(&self, name: &str) -> usize {
        let field = self.fields().into_iter().find(|field| field.name == name);
        field.unwrap_or_else(|| panic!("{} has no field {name}", Self::NAME)).offset
    }
}

/// Add a field of a size and an alignment to a struct layout that ends at `end`, and get its offset.
#[doc(hidden)]
pub fn place_field(end: &mut usize, size: usize, align: usize, pack: usize, max_align: &mut usize) -> usize {
    let align = align.min(pack).max(1);
    *max_align = (*max_align).max(align);
    let offset = end.next_multiple_of(align);
    *end = offset + size;
    offset
}

/// MSVC packs structs to 8 bytes on x86 and to 16 bytes on x64 by default.
#[doc(hidden)]
pub fn get_default_pack(ptr_size: usize) -> usize {
    if ptr_size == 0 { 1 } else { ptr_size * 2 }
}

/// Get the name of a C field from its identifier. Names that are keywords are `r#type` and `Self_` in the Rust struct.
#[doc(hidden)]
pub fn get_field_name(identifier: &'static str) -> &'static str {
    if identifier == "Self_" { "Self" } else { identifier.strip_prefix("r#").unwrap_or(identifier) }
}

/// Overwrite the start of an array field, as an assignment of bytes to a C array does.
pub fn overwrite(field: &mut [u8], data: &[u8]) {
    field[..data.len()].copy_from_slice(data);
}

#[macro_export]
macro_rules! emu_struct {
    ($(
        $(#[$meta:meta])*
        pub struct $name:ident $(($($param:ident : $param_type:ty),* $(,)?))? $(for $size:ident)? $(pack($pack:literal))? {
            $($(#[$field_meta:meta])* $field:ident : $type:ty $(= $length:expr)?),* $(,)?
        }
    )*) => {$(
        $(#[$meta])*
        #[allow(non_snake_case, non_camel_case_types)]
        #[derive(Clone, Debug, PartialEq)]
        pub struct $name {
            ptr_size: usize,
            $($(#[$field_meta])* pub $field: <$type as $crate::emu_struct::Layout>::Value,)*
        }

        #[allow(non_snake_case, unused_mut, unused_variables, dead_code)]
        impl $name {
            pub fn new(ptr_size: usize $($(, $param: $param_type)*)?) -> Self {
                use $crate::emu_struct::Layout;
                let mut this = Self { ptr_size, $($field: <$type as Layout>::create(ptr_size),)* };
                $(let $size = ptr_size;)?
                $($(<$type as Layout>::resize(&mut this.$field, ptr_size, $length);)?)*
                this
            }

            /// Create the struct from the bytes of guest memory.
            pub fn from_bytes(ptr_size: usize $($(, $param: $param_type)*)?, data: &[u8]) -> Self {
                let mut this = Self::new(ptr_size $($(, $param)*)?);
                $crate::emu_struct::EmuStruct::cast(&mut this, data);
                this
            }

            fn get_pack(ptr_size: usize) -> usize {
                [$($pack,)? $crate::emu_struct::get_default_pack(ptr_size)][0]
            }

            fn get_max_align(ptr_size: usize) -> usize {
                use $crate::emu_struct::Layout;
                1 $(.max(<$type as Layout>::align(ptr_size)))*
            }
        }

        impl $crate::emu_struct::EmuStruct for $name {
            const NAME: &'static str = stringify!($name);

            fn ptr_size(&self) -> usize {
                self.ptr_size
            }

            #[allow(unused_mut, unused_variables)]
            fn fields(&self) -> Vec<$crate::emu_struct::FieldLayout> {
                use $crate::emu_struct::{Layout, get_field_name, place_field};
                let pack = Self::get_pack(self.ptr_size);
                let (mut end, mut max_align) = (0, 1);
                vec![$({
                    let size = <$type as Layout>::size(&self.$field, self.ptr_size);
                    let align = <$type as Layout>::align(self.ptr_size);
                    let offset = place_field(&mut end, size, align, pack, &mut max_align);
                    $crate::emu_struct::FieldLayout { name: get_field_name(stringify!($field)), offset, size }
                }),*]
            }

            fn sizeof(&self) -> usize {
                let align = Self::get_max_align(self.ptr_size).min(Self::get_pack(self.ptr_size));
                $crate::emu_struct::EmuStruct::fields(self).last().map_or(0, |field| field.offset + field.size).next_multiple_of(align)
            }

            #[allow(unused_mut, unused_variables, unused_assignments)]
            fn get_bytes(&self) -> Vec<u8> {
                use $crate::emu_struct::Layout;
                let mut out = vec![0; $crate::emu_struct::EmuStruct::sizeof(self)];
                let mut fields = $crate::emu_struct::EmuStruct::fields(self).into_iter();
                $(
                    let field = fields.next().expect("each field has a layout");
                    <$type as Layout>::write(
                        &self.$field,
                        self.ptr_size,
                        &mut out[field.offset..field.offset + field.size],
                    );
                )*
                out
            }

            #[allow(unused_mut, unused_variables)]
            fn cast(&mut self, data: &[u8]) {
                use $crate::emu_struct::Layout;
                let mut fields = $crate::emu_struct::EmuStruct::fields(self).into_iter();
                $(
                    let field = fields.next().expect("each field has a layout");
                    if let Some(data) = data.get(field.offset..field.offset + field.size) {
                        <$type as Layout>::read(&mut self.$field, self.ptr_size, data);
                    }
                )*
            }
        }

        impl $crate::emu_struct::Layout for $name {
            type Value = $name;

            #[allow(unused_variables)]
            fn create(ptr_size: usize) -> $name {
                $crate::__create_nested!($name, ptr_size $(, ($($param),*))?)
            }

            fn size(value: &$name, _: usize) -> usize {
                $crate::emu_struct::EmuStruct::sizeof(value)
            }

            fn align(ptr_size: usize) -> usize {
                $name::get_max_align(ptr_size).min($name::get_pack(ptr_size))
            }

            fn write(value: &$name, _: usize, out: &mut [u8]) {
                out.copy_from_slice(&$crate::emu_struct::EmuStruct::get_bytes(value));
            }

            fn read(value: &mut $name, _: usize, data: &[u8]) {
                $crate::emu_struct::EmuStruct::cast(value, data);
            }
        }
    )*};
}

#[doc(hidden)]
#[macro_export]
macro_rules! __create_nested {
    ($name:ident, $ptr_size:ident) => {
        $name::new($ptr_size)
    };
    ($name:ident, $ptr_size:ident, ($($param:ident),*)) => {
        unreachable!(concat!(stringify!($name), " has parameters, so it cannot be a field"))
    };
}

/// Declare a C union. Each member is a view of the same bytes, with a `get_<member>` and a `set_<member>` method.
///
/// The attribute-like form `Name: Type` of each member is the same as in `emu_struct!`.
#[macro_export]
macro_rules! emu_union {
    ($(
        $(#[$meta:meta])*
        pub union $name:ident {
            $($member:ident / $getter:ident / $setter:ident : $type:ty),* $(,)?
        }
    )*) => {$(
        $(#[$meta])*
        #[allow(non_camel_case_types)]
        #[derive(Clone, Debug, PartialEq)]
        pub struct $name {
            ptr_size: usize,
            bytes: Vec<u8>,
        }

        #[allow(non_snake_case, dead_code)]
        impl $name {
            pub fn new(ptr_size: usize) -> Self {
                use $crate::emu_struct::Layout;
                let size = 0 $(.max(<$type as Layout>::size(&<$type as Layout>::create(ptr_size), ptr_size)))*;
                let align = <$name as Layout>::align(ptr_size);
                Self { ptr_size, bytes: vec![0; size.next_multiple_of(align)] }
            }

            $(
                pub fn $getter(&self) -> <$type as $crate::emu_struct::Layout>::Value {
                    use $crate::emu_struct::Layout;
                    let mut value = <$type as Layout>::create(self.ptr_size);
                    let size = <$type as Layout>::size(&value, self.ptr_size);
                    <$type as Layout>::read(&mut value, self.ptr_size, &self.bytes[..size]);
                    value
                }

                pub fn $setter(&mut self, value: <$type as $crate::emu_struct::Layout>::Value) {
                    use $crate::emu_struct::Layout;
                    let size = <$type as Layout>::size(&value, self.ptr_size);
                    <$type as Layout>::write(&value, self.ptr_size, &mut self.bytes[..size]);
                }
            )*
        }

        impl $crate::emu_struct::EmuStruct for $name {
            const NAME: &'static str = stringify!($name);

            fn ptr_size(&self) -> usize {
                self.ptr_size
            }

            fn fields(&self) -> Vec<$crate::emu_struct::FieldLayout> {
                use $crate::emu_struct::Layout;
                vec![$({
                    let size = <$type as Layout>::size(&<$type as Layout>::create(self.ptr_size), self.ptr_size);
                    $crate::emu_struct::FieldLayout { name: stringify!($member), offset: 0, size }
                }),*]
            }

            fn sizeof(&self) -> usize {
                self.bytes.len()
            }

            fn get_bytes(&self) -> Vec<u8> {
                self.bytes.clone()
            }

            fn cast(&mut self, data: &[u8]) {
                let size = data.len().min(self.bytes.len());
                self.bytes[..size].copy_from_slice(&data[..size]);
            }
        }

        impl $crate::emu_struct::Layout for $name {
            type Value = $name;

            fn create(ptr_size: usize) -> $name {
                $name::new(ptr_size)
            }

            fn size(value: &$name, _: usize) -> usize {
                value.bytes.len()
            }

            fn align(ptr_size: usize) -> usize {
                let align = 1 $(.max(<$type as $crate::emu_struct::Layout>::align(ptr_size)))*;
                align.min($crate::emu_struct::get_default_pack(ptr_size))
            }

            fn write(value: &$name, _: usize, out: &mut [u8]) {
                out.copy_from_slice(&value.bytes);
            }

            fn read(value: &mut $name, _: usize, data: &[u8]) {
                value.bytes.copy_from_slice(data);
            }
        }
    )*};
}

#[cfg(test)]
mod tests {
    use super::*;

    emu_struct! {
        pub struct Inner {
            a: u8,
            b: Ptr,
        }

        pub struct Outer(width: usize) {
            first: u16,
            inner: Inner,
            text: Array<u8> = 3 * width,
            many: [Inner; 2],
        }
    }

    emu_union! {
        pub union Either {
            number / get_number / set_number: u32,
            inner / get_inner / set_inner: Inner,
        }
    }

    #[test]
    fn a_struct_has_the_layout_of_its_pointer_size() {
        for (ptr_size, offsets, size) in [(4, [0, 4, 12, 20], 36), (8, [0, 8, 24, 32], 64)] {
            let outer = Outer::new(ptr_size, 2);
            assert_eq!(outer.fields().iter().map(|f| f.offset).collect::<Vec<_>>(), offsets);
            assert_eq!(outer.sizeof(), size);
        }
    }

    #[test]
    fn bytes_survive_a_round_trip() {
        let mut outer = Outer::new(8, 1);
        outer.first = 0x1234;
        outer.inner.b = 0x1122_3344_5566_7788;
        overwrite(&mut outer.text, b"ab");
        outer.many[1].a = 7;
        let bytes = outer.get_bytes();
        assert_eq!(bytes[..2], [0x34, 0x12]);
        assert_eq!(Outer::from_bytes(8, 1, &bytes), outer);
    }

    #[test]
    fn the_members_of_a_union_share_their_bytes() {
        let mut either = Either::new(4);
        let mut inner = Inner::new(4);
        inner.a = 5;
        inner.b = 9;
        either.set_inner(inner);
        assert_eq!((either.sizeof(), either.get_number()), (8, 5));
    }
}

//! Read the imports of a PE image that the guest mapped itself, for example by process hollowing.
use crate::{
    bail,
    errors::Result,
    pe::{is_valid_dos_filename, is_valid_function_name},
    pyutil::repr_str,
};

/// Read guest memory: `read(address, size)`. The result is an error if the memory is not readable.
pub type Reader<'a> = dyn FnMut(u64, usize) -> Result<Vec<u8>> + 'a;

const DESCRIPTOR_SIZE: u32 = 20;

fn get_uint(data: &[u8]) -> u64 {
    data.iter().rev().fold(0, |value, byte| (value << 8) | u64::from(*byte))
}

fn get_u32(data: &[u8], offset: usize) -> u32 {
    data.get(offset..offset + 4).map_or(0, |bytes| get_uint(bytes) as u32)
}

#[derive(Clone, Copy, Debug)]
struct MappedImage {
    base: u64,
    image_size: u32,
}

impl MappedImage {
    fn read_rva(&self, read: &mut Reader, rva: u64, size: usize) -> Result<Vec<u8>> {
        if rva + size as u64 > self.image_size.into() {
            bail!(Value, "import RVA outside image");
        }
        let data = read(self.base.wrapping_add(rva), size)?;
        if data.len() != size {
            bail!(Value, "truncated import data");
        }
        Ok(data)
    }

    fn read_name(&self, read: &mut Reader, rva: u64, is_dll: bool) -> Result<String> {
        if rva >= self.image_size.into() {
            bail!(Value, "import name RVA outside image");
        }
        // Read one byte at a time, so that a name at the end of a page does not fail.
        let mut name = Vec::new();
        for offset in 0..(u64::from(self.image_size) - rva).min(4096) {
            let byte = self.read_rva(read, rva + offset, 1)?[0];
            if byte != 0 {
                name.push(byte);
                continue;
            }
            if name.is_empty() {
                bail!(Value, "invalid import name");
            }
            let text: String = name.iter().map(|byte| char::from(*byte)).collect();
            if !is_dll {
                if !is_valid_function_name(&name) {
                    bail!(Value, "invalid import function name");
                }
                return Ok(text);
            }
            let ascii_name: Vec<u8> =
                name.iter().map(|byte| if byte.is_ascii() { *byte } else { b'x' }).collect();
            if !is_valid_dos_filename(&ascii_name) {
                bail!(Value, "invalid import DLL name");
            }
            if !name.is_ascii() {
                log::warn!("non-ASCII injected import DLL name decoded as Latin-1: {}", repr_str(&text));
            }
            return Ok(text);
        }
        bail!(Value, "unterminated import name")
    }
}

/// An entry in the IAT of a mapped image.
#[derive(Clone, Debug)]
pub struct ImportSlot {
    image: MappedImage,
    pub dll: String,
    /// The address of the IAT entry.
    pub iat: u64,
    /// The value from the ILT, or from the IAT if the image has no ILT.
    pub thunk: u64,
    /// The value in the IAT now.
    pub current: u64,
    pub has_ilt: bool,
    pub ptr_size: usize,
}

impl ImportSlot {
    fn get_ordinal_flag(&self) -> u64 {
        1 << (self.ptr_size * 8 - 1)
    }

    pub fn is_ordinal(&self) -> bool {
        self.thunk & self.get_ordinal_flag() != 0
    }

    /// Test whether the IAT entry already holds an address, and there is no ILT to get the name from.
    pub fn is_bound_externally(&self) -> bool {
        !self.has_ilt && !self.is_ordinal() && self.thunk >= self.image.image_size.into()
    }

    /// Get the import name, or `ordinal_N` for an import by ordinal.
    ///
    /// # Errors
    /// `EmuError::Value` if the name is outside the image or is not valid.
    pub fn get_reference(&self, read: &mut Reader) -> Result<String> {
        if self.is_ordinal() {
            if self.thunk & !(self.get_ordinal_flag() | 0xFFFF) != 0 {
                bail!(Value, "reserved bits in ordinal import");
            }
            return Ok(format!("ordinal_{}", self.thunk & 0xFFFF));
        }
        self.image.read_name(read, self.thunk + 2, false)
    }
}

/// A descriptor whose thunks the caller reads.
struct ThunkTable {
    dll: String,
    thunk_rva: u32,
    iat_rva: u32,
    has_ilt: bool,
    index: u32,
}

/// The IAT entries of a mapped image. Each call of `next` reads the memory of one entry.
pub struct ImportSlots {
    image: MappedImage,
    ptr_size: usize,
    import_rva: u32,
    descriptor: u32,
    descriptor_count: u32,
    table: Option<ThunkTable>,
}

/// Get the IAT entries of the PE image at `base`.
///
/// The result has no entries if the memory at `base` is not a PE image for this pointer size, or if the image has no
/// imports. Check each RVA against SizeOfImage, and limit the number of descriptors and thunks to read. Stop at a
/// descriptor that cannot be read. Skip a descriptor without a valid DLL name, and the rest of a thunk table that cannot
/// be read. Log a warning for each of these.
///
/// # Errors
/// An error of `read` if the headers cannot be read, `EmuError::Value` if the import directory is outside the image.
pub fn get_import_slots(read: &mut Reader, base: u64, ptr_size: usize) -> Result<Option<ImportSlots>> {
    let dos = read(base, 0x40)?;
    let nt_rva = u64::from(get_u32(&dos, 0x3C));
    if !dos.starts_with(b"MZ") || nt_rva > 0x100000 {
        return Ok(None);
    }
    let nt_address = base.wrapping_add(nt_rva);
    let header = read(nt_address, 24)?;
    if !header.starts_with(b"PE\0\0") {
        return Ok(None);
    }
    let (min_size, expected_magic, directory_offset) =
        if ptr_size == 8 { (0x80, 0x20B, 112) } else { (0x70, 0x10B, 96) };
    let opt_size = header.get(20..22).map_or(0, get_uint) as usize;
    if !(min_size..=0x1000).contains(&opt_size) {
        return Ok(None);
    }
    let opt = read(nt_address.wrapping_add(24), opt_size)?;
    if opt.len() < opt_size || get_uint(&opt[..2]) != expected_magic {
        return Ok(None);
    }
    let image_size = get_u32(&opt, 56);
    let (import_rva, import_size) =
        (get_u32(&opt, directory_offset + 8), get_u32(&opt, directory_offset + 12));
    if get_u32(&opt, directory_offset - 4) < 2 || import_rva == 0 && import_size == 0 {
        return Ok(None);
    }
    if import_rva == 0
        || import_size == 0
        || u64::from(import_rva) + u64::from(import_size) > image_size.into()
    {
        bail!(Value, "import directory outside image");
    }
    Ok(Some(ImportSlots {
        image: MappedImage { base, image_size },
        ptr_size,
        import_rva,
        descriptor: 0,
        descriptor_count: (import_size / DESCRIPTOR_SIZE).min(4096),
        table: None,
    }))
}

impl ImportSlots {
    /// Read the next entry.
    pub fn next(&mut self, read: &mut Reader) -> Option<ImportSlot> {
        loop {
            if self.table.is_none() {
                self.table = Some(self.read_descriptor(read)?);
            }
            if let Some(slot) = self.read_slot(read) {
                return Some(slot);
            }
            self.table = None;
        }
    }

    fn read_descriptor(&mut self, read: &mut Reader) -> Option<ThunkTable> {
        let base = self.image.base;
        while self.descriptor < self.descriptor_count {
            let index = self.descriptor;
            self.descriptor += 1;
            let rva = u64::from(self.import_rva) + u64::from(index * DESCRIPTOR_SIZE);
            let descriptor = match self.image.read_rva(read, rva, DESCRIPTOR_SIZE as usize) {
                Ok(descriptor) => descriptor,
                Err(error) => {
                    log::warn!("unreadable injected PE import descriptor at 0x{base:x}: {error}");
                    self.descriptor = self.descriptor_count;
                    return None;
                }
            };
            if descriptor.iter().all(|byte| *byte == 0) {
                self.descriptor = self.descriptor_count;
                return None;
            }
            let [ilt_rva, name_rva, iat_rva] = [0, 12, 16].map(|offset| get_u32(&descriptor, offset));
            match self.read_dll_name(read, name_rva, iat_rva) {
                Ok(dll) => {
                    let thunk_rva = if ilt_rva != 0 { ilt_rva } else { iat_rva };
                    return Some(ThunkTable { dll, thunk_rva, iat_rva, has_ilt: ilt_rva != 0, index: 0 });
                }
                Err(error) => {
                    log::warn!("skipping injected PE import descriptor {index} at 0x{base:x}: {error}");
                }
            }
        }
        log::warn!("unterminated injected PE import descriptor table at 0x{base:x}");
        None
    }

    fn read_dll_name(&self, read: &mut Reader, name_rva: u32, iat_rva: u32) -> Result<String> {
        if name_rva == 0 || iat_rva == 0 {
            bail!(Value, "incomplete import descriptor");
        }
        self.image.read_name(read, name_rva.into(), true)
    }

    fn read_slot(&mut self, read: &mut Reader) -> Option<ImportSlot> {
        let (image, ptr_size) = (self.image, self.ptr_size);
        let table = self.table.as_mut()?;
        if table.index >= (image.image_size / ptr_size as u32).min(65536) {
            log::warn!("unterminated injected PE import thunk table at 0x{:x}", image.base);
            return None;
        }
        let offset = u64::from(table.index) * ptr_size as u64;
        table.index += 1;
        let iat_rva = u64::from(table.iat_rva) + offset;
        let mut read_pointer = |rva| image.read_rva(read, rva, ptr_size).map(|data| get_uint(&data));
        let result = read_pointer(u64::from(table.thunk_rva) + offset).and_then(|thunk| match thunk {
            0 => Ok(None),
            thunk => Ok(Some((thunk, read_pointer(iat_rva)?))),
        });
        match result {
            Ok(values) => values.map(|(thunk, current)| ImportSlot {
                image,
                dll: table.dll.clone(),
                iat: image.base.wrapping_add(iat_rva),
                thunk,
                current,
                has_ilt: table.has_ilt,
                ptr_size,
            }),
            // Skip the rest of this thunk table. The other descriptors do not depend on it.
            Err(error) => {
                log::warn!("skipping injected PE import table {} at 0x{:x}: {error}", table.dll, image.base);
                None
            }
        }
    }
}

//! The number of memory accesses of the guest.
use icicle_cpu::{StoreRef, TraceStore};
use pcode::{Instruction, Op, Value, VarNode};
use rustc_hash::{FxHashMap, FxHashSet};

use super::optimize::truncate;

const PAGE_SHIFT: u32 = 12;
const PAGE_SIZE: u64 = 1 << PAGE_SHIFT;
/// The number of low bits of an address that a chunk covers. A 32-bit guest has one chunk.
const CHUNK_SHIFT: u32 = 32;
const CHUNK_PAGES: usize = 1 << (CHUNK_SHIFT - PAGE_SHIFT);
/// The number of low bits of an address that a directory covers, and the number of its entries.
const DIRECTORY_SHIFT: u32 = 48;
const DIRECTORY_ENTRIES: usize = 1 << (DIRECTORY_SHIFT - CHUNK_SHIFT);
const DIRECTORY_SIZE: usize = DIRECTORY_ENTRIES * 8;
/// The size of the counts of one page: the reads and the writes.
const COUNTS_SHIFT: u32 = 4;
/// The size of a chunk: the state of each page in one byte, and the counts of each page.
const CHUNK_SIZE: usize = CHUNK_PAGES + (CHUNK_PAGES << COUNTS_SHIFT);
/// The size of the table of a 64-bit guest.
const TABLE_SIZE: usize = 16 * CHUNK_SIZE;

/// Counts the accesses of each page.
///
/// Some pages hold more than one thing that the owner counts, for example two small allocations. The owner gives these
/// pages to `count_addresses`, and gets the counts of each address in them.
///
/// The counts of the other pages are in a table, so that p-code can add to them. The state of a page is 1 if p-code can
/// add to its counts. `add` sets the state at the first access after a call of `drain`.
///
/// A chunk of the table is for 4 GB of the address space. The table of a 32-bit guest has one chunk. In the table of a
/// 64-bit guest, a directory after the first chunk has the offsets of other directories by the first 16 bits of an
/// address. The next 16 bits select the offset of a chunk from these. An offset of zero is for a part of the address space
/// without a directory or a chunk, because the first chunk has only zeros. The host gives memory only to the parts of the
/// table that have data.
pub struct AccessCounts {
    table: Vec<u64>,
    /// The size of the part of the table that is in use.
    used: usize,
    is_64bit: bool,
    /// The pages with a count for each address.
    exact_pages: FxHashSet<u64>,
    /// The counts that are not in the table, by the address of the page or of the access.
    other_counts: FxHashMap<u64, [u64; 2]>,
    /// The pages with the state 1.
    active_pages: Vec<u64>,
}

impl TraceStore for AccessCounts {
    fn data(&self) -> &[u8] {
        self.table.data()
    }

    fn data_mut(&mut self) -> &mut [u8] {
        self.table.data_mut()
    }
}

/// Accesses at constant distances from each other.
pub struct AccessGroup {
    /// The address of the first access.
    pub base: Value,
    /// The lowest and the highest distance of an access from the first one.
    pub range: (i64, i64),
    /// The position of each access in the p-code, its distance from the first one, and whether it is a write.
    pub accesses: Vec<(usize, i64, bool)>,
}

/// The variables for `AccessCounts::emit`. Each has 8 bytes.
#[derive(Clone, Copy)]
pub struct CountVariables {
    pub address: VarNode,
    pub page: VarNode,
    pub counts: VarNode,
    pub value: VarNode,
    pub state: VarNode,
}

impl AccessCounts {
    pub fn new(is_64bit: bool) -> Self {
        let size = if is_64bit { TABLE_SIZE } else { CHUNK_SIZE };
        Self {
            table: vec![0; size / 8],
            used: CHUNK_SIZE + DIRECTORY_SIZE,
            is_64bit,
            exact_pages: FxHashSet::default(),
            other_counts: FxHashMap::default(),
            active_pages: Vec::new(),
        }
    }

    /// Get the offset in an entry of a directory. If it is zero, use a new part of the table, if there is one.
    fn get_or_allocate(&mut self, entry: usize, size: usize) -> Option<usize> {
        if self.table[entry] == 0 {
            if self.used + size > TABLE_SIZE {
                return None;
            }
            self.table[entry] = self.used as u64;
            self.used += size;
        }
        Some(self.table[entry] as usize)
    }

    /// Get the offset of the chunk of a page, or `None` if the table is full.
    fn get_chunk(&mut self, page: u64) -> Option<usize> {
        if !self.is_64bit {
            return Some(0);
        }
        let number = page as usize / CHUNK_PAGES;
        let directory = self.get_or_allocate(CHUNK_SIZE / 8 + number / DIRECTORY_ENTRIES, DIRECTORY_SIZE)?;
        self.get_or_allocate(directory / 8 + number % DIRECTORY_ENTRIES, CHUNK_SIZE)
    }

    /// Count an access to mapped memory.
    pub fn add(&mut self, address: u64, is_write: bool) {
        let page = address >> PAGE_SHIFT;
        let index = page as usize % CHUNK_PAGES;
        let Some(chunk) = self.get_chunk(page) else {
            let key = if self.exact_pages.contains(&page) { address } else { page << PAGE_SHIFT };
            self.other_counts.entry(key).or_default()[is_write as usize] += 1;
            return;
        };
        if self.data()[chunk + index] == 0 {
            if self.exact_pages.contains(&page) {
                self.other_counts.entry(address).or_default()[is_write as usize] += 1;
                return;
            }
            self.data_mut()[chunk + index] = 1;
            self.active_pages.push(page);
        }
        self.table[(chunk + CHUNK_PAGES) / 8 + 2 * index + is_write as usize] += 1;
    }

    /// Whether the p-code of `emit` counts the accesses of a group with the lowest access at `address`.
    pub fn is_counted(&mut self, address: u64, group: &AccessGroup) -> bool {
        let page = address >> PAGE_SHIFT;
        let last = address % PAGE_SIZE + (group.range.1 - group.range.0) as u64;
        last < PAGE_SIZE
            && self.get_chunk(page).is_some_and(|chunk| self.data()[chunk + page as usize % CHUNK_PAGES] != 0)
    }

    /// Add p-code that counts the accesses of a group, if they are in one page and the state of this page is 1.
    /// Otherwise the p-code sets the lowest bit of `skipped`. `store` is the store of this table.
    pub fn emit(
        &self,
        output: &mut Vec<Instruction>,
        store: StoreRef,
        variables: CountVariables,
        skipped: VarNode,
        group: &AccessGroup,
    ) {
        let CountVariables { address, page, counts, value, state: other } = variables;
        let state = other.truncate(1);
        let size = group.base.size();
        let lowest = address.truncate(size);
        output.push(
            (lowest, Op::IntAdd, group.base, Value::Const(truncate(group.range.0 as u64, size), size)).into(),
        );
        if size < 8 {
            output.push((address, Op::ZeroExtend, lowest).into());
        }
        output.push((page, Op::IntRight, address, PAGE_SHIFT as u64).into());
        // Safety: each offset in a directory is the start of a directory or of a chunk in the table, and the page of a
        // 32-bit address is in the only chunk.
        unsafe {
            let mut chunk = Value::from(0_u64);
            if self.is_64bit {
                output.push((page, Op::IntAnd, page, CHUNK_PAGES as u64 - 1).into());
                output.push((value, Op::IntRight, address, DIRECTORY_SHIFT as u64).into());
                output.push((value, Op::IntLeft, value, 3_u64).into());
                output.push((value, Op::IntAdd, value, CHUNK_SIZE as u64).into());
                output.push(store.load_unchecked(value, value));
                output.push((counts, Op::IntRight, address, CHUNK_SHIFT as u64 - 3).into());
                output.push((counts, Op::IntAnd, counts, (DIRECTORY_ENTRIES as u64 - 1) << 3).into());
                output.push((counts, Op::IntAdd, counts, value).into());
                output.push(store.load_unchecked(counts, counts));
                chunk = counts.into();
            }
            output.push((value, Op::IntAdd, page, chunk).into());
            output.push(store.load_unchecked(state, value));
            output.push((page, Op::IntLeft, page, COUNTS_SHIFT as u64).into());
            output.push((counts, Op::IntAdd, page, chunk).into());

            output.push((state, Op::IntXor, state, 1_u8).into());
            let span = (group.range.1 - group.range.0) as u64;
            if span > 0 {
                output.push((address, Op::IntAnd, address, PAGE_SIZE - 1).into());
                output.push((address, Op::IntAdd, address, span).into());
                output.push((address, Op::IntRight, address, PAGE_SHIFT as u64).into());
                output.push((state, Op::IntOr, state, address.truncate(1)).into());
            }
            output.push((other, Op::ZeroExtend, state).into());
            output.push((skipped, Op::IntOr, skipped, other).into());
            // Zero if the p-code must not count.
            output.push((page, Op::IntSub, other, 1_u64).into());

            let writes = group.accesses.iter().filter(|(_, _, is_write)| *is_write).count() as u64;
            let reads = group.accesses.len() as u64 - writes;
            for (total, offset) in [(reads, CHUNK_PAGES as u64), (writes, CHUNK_PAGES as u64 + 8)] {
                if total > 0 {
                    output.push((other, Op::IntAnd, page, total).into());
                    output.push((value, Op::IntAdd, counts, offset).into());
                    output.push(store.load_unchecked(address, value));
                    output.push((address, Op::IntAdd, address, other).into());
                    output.push(store.store_unchecked(value, address));
                }
            }
        }
    }

    /// Set the state of the pages that p-code counts to 0, and move their counts out of the table.
    fn clear_table(&mut self) {
        for page in std::mem::take(&mut self.active_pages) {
            let chunk = self.get_chunk(page).expect("the page has a chunk");
            let index = page as usize % CHUNK_PAGES;
            self.data_mut()[chunk + index] = 0;
            let start = (chunk + CHUNK_PAGES) / 8 + 2 * index;
            let [reads, writes] = [start, start + 1].map(|index| std::mem::take(&mut self.table[index]));
            let counts = self.other_counts.entry(page << PAGE_SHIFT).or_default();
            (counts[0], counts[1]) = (counts[0] + reads, counts[1] + writes);
        }
    }

    /// Count each address in a range of pages. `last` is inclusive.
    pub fn count_addresses(&mut self, first: u64, last: u64) {
        self.clear_table();
        self.exact_pages.extend(first..=last);
    }

    /// Count the accesses of each page in a range as a whole. `last` is inclusive.
    pub fn count_pages(&mut self, first: u64, last: u64) {
        self.exact_pages.retain(|page| !(first..=last).contains(page));
    }

    /// Hand the counts since the last call to `consume`: an address, the reads and the writes. The address is the start
    /// of the page, but for the pages of `count_addresses` it is the address of the accesses.
    pub fn drain(&mut self, mut consume: impl FnMut(u64, u64, u64)) {
        self.clear_table();
        for (address, [reads, writes]) in self.other_counts.drain() {
            consume(address, reads, writes);
        }
    }
}

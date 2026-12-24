//! The places of the guest memory in the address space that Unicorn uses to find changes of code.
//!
//! Unicorn gives each mapping a range of numbers, and looks for the code at a number when the guest writes there. The
//! ranges of two mappings can overlap, because Unicorn puts a new mapping behind the smallest one and not behind the
//! last one. A write then looks like a change of code in the other mapping. If the write changes the block of code that
//! runs, Unicorn starts the instruction a second time, and it counts twice. Unicorn looks only at writes to executable
//! memory.

const PAGE_SHIFT: u32 = 12;
/// The alignment, in pages, of a mapping after the first one was removed.
const ALIGNMENT: u64 = 64;
/// More pages than a guest can have.
const LIMIT: u64 = 1 << 52;

#[derive(Clone, Copy, Debug)]
struct Mapping {
    /// The number of the first page in the guest.
    page: u64,
    page_count: u64,
    /// The place of the first page.
    place: u64,
    is_executable: bool,
}

impl Mapping {
    fn end(&self) -> u64 {
        self.page + self.page_count
    }
}

/// The mappings, from the largest to the smallest one, and mappings of the same size in the order of their creation.
#[derive(Debug, Default)]
pub struct RamLayout {
    mappings: Vec<Mapping>,
    has_removed: bool,
}

impl RamLayout {
    /// Add a mapping. `end` is inclusive.
    pub fn map(&mut self, begin: u64, end: u64, is_executable: bool) {
        self.add(begin >> PAGE_SHIFT, (end >> PAGE_SHIFT) + 1, is_executable);
    }

    /// Remove a range. The rest of a mapping gets a new place. `end` is inclusive.
    pub fn unmap(&mut self, begin: u64, end: u64) {
        self.split(begin, end, None);
    }

    /// Change the permissions of a range. If the range is a part of a mapping, all parts get new places. `end` is
    /// inclusive.
    pub fn protect(&mut self, begin: u64, end: u64, is_executable: bool) {
        self.split(begin, end, Some(is_executable));
    }

    /// Whether a write to `address` changes a byte of the code from `begin` to `end`, which is exclusive.
    pub fn is_write_to_code(&self, address: u64, size: u8, begin: u64, end: u64) -> bool {
        let last = address.wrapping_add(size as u64 - 1);
        let written = [(address, last.min(address | 0xfff)), (last & !0xfff, last)];
        let code = [(begin, (end - 1).min(begin | 0xfff)), ((end - 1) & !0xfff, end - 1)];
        let written =
            written.map(|range| self.find_places(range).filter(|(_, mapping)| mapping.is_executable));
        let code = code.map(|range| self.find_places(range));
        code.into_iter().flatten().any(|((code_begin, code_end), _)| {
            let mut written = written.iter().flatten();
            written.any(|((begin, end), _)| *begin <= code_end && code_begin <= *end)
        })
    }

    /// Get the places of the first and the last byte of a range in one page, and its mapping.
    fn find_places(&self, (begin, end): (u64, u64)) -> Option<((u64, u64), &Mapping)> {
        let page = begin >> PAGE_SHIFT;
        let mapping = self.mappings.iter().find(|m| (m.page..m.end()).contains(&page))?;
        let place = (mapping.place + page - mapping.page) << PAGE_SHIFT;
        Some(((place | begin & 0xfff, place | end & 0xfff), mapping))
    }

    fn add(&mut self, page: u64, end: u64, is_executable: bool) {
        let page_count = end - page;
        let place = self.choose_place(page_count);
        let index = self.mappings.iter().position(|m| m.page_count < page_count);
        self.mappings
            .insert(index.unwrap_or(self.mappings.len()), Mapping { page, page_count, place, is_executable });
    }

    fn choose_place(&self, page_count: u64) -> u64 {
        let Some(smallest) = self.mappings.last() else { return 0 };
        if !self.has_removed {
            return smallest.place + smallest.page_count;
        }
        let gaps = self.mappings.iter().map(|mapping| {
            let start = (mapping.place + mapping.page_count).next_multiple_of(ALIGNMENT);
            let following = self.mappings.iter().map(|m| m.place).filter(|place| *place >= start);
            (following.min().unwrap_or(LIMIT) - start, start)
        });
        let smallest_gap = gaps.filter(|(size, _)| *size >= page_count).min_by_key(|(size, _)| *size);
        smallest_gap.map_or(LIMIT, |(_, start)| start)
    }

    /// Take a range out of its mappings, and add it again if it stays.
    fn split(&mut self, begin: u64, end: u64, is_executable: Option<bool>) {
        let (page, end) = (begin >> PAGE_SHIFT, (end >> PAGE_SHIFT) + 1);
        let mut changed: Vec<Mapping> =
            self.mappings.iter().filter(|m| m.page < end && page < m.end()).copied().collect();
        changed.sort_unstable_by_key(|mapping| mapping.page);
        for mapping in changed {
            let (from, to) = (page.max(mapping.page), end.min(mapping.end()));
            if (from, to) == (mapping.page, mapping.end())
                && let Some(is_executable) = is_executable
            {
                let mapping = self.mappings.iter_mut().find(|m| m.page == mapping.page);
                mapping.expect("the mapping is in the list").is_executable = is_executable;
                continue;
            }
            self.mappings.retain(|m| m.page != mapping.page);
            self.has_removed = true;
            let old = Some(mapping.is_executable);
            for (from, to, is_executable) in
                [(mapping.page, from, old), (from, to, is_executable), (to, mapping.end(), old)]
            {
                if let Some(is_executable) = is_executable.filter(|_| from < to) {
                    self.add(from, to, is_executable);
                }
            }
        }
    }
}

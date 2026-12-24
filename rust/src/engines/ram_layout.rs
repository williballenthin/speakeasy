//! The places of the guest memory in the address space that Unicorn uses to find changes of code.
//!
//! Unicorn gives each mapping a range of numbers, and looks for the code at a number when the guest writes there. The
//! ranges of two mappings can overlap, because Unicorn puts a new mapping behind the smallest one and not behind the
//! last one. A write then looks like a change of code in the other mapping. If the write changes the block of code that
//! runs, Unicorn starts the instruction a second time, and it counts twice. Unicorn looks only at writes to executable
//! memory.

use std::{
    cmp::Reverse,
    collections::{BTreeMap, BTreeSet},
};

const PAGE_SHIFT: u32 = 12;
/// The alignment, in pages, of a mapping after the first one was removed.
const ALIGNMENT: u64 = 64;
/// More pages than a guest can have.
const LIMIT: u64 = 1 << 52;

/// The position in the list of Unicorn: from the largest to the smallest mapping, and mappings of the same size in the
/// order of their creation.
type Rank = (Reverse<u64>, u64);

#[derive(Clone, Copy, Debug)]
struct Mapping {
    /// The number of the first page in the guest.
    page: u64,
    page_count: u64,
    /// The place of the first page.
    place: u64,
    is_executable: bool,
    /// The number of mappings that were created before.
    created: u64,
}

impl Mapping {
    fn end(&self) -> u64 {
        self.page + self.page_count
    }

    fn rank(&self) -> Rank {
        (Reverse(self.page_count), self.created)
    }

    /// The first aligned place behind the mapping.
    fn next_start(&self) -> u64 {
        (self.place + self.page_count).next_multiple_of(ALIGNMENT)
    }
}

/// The mappings, with indexes that make each change cheap also if there are thousands of them.
#[derive(Debug, Default)]
pub struct RamLayout {
    /// The mappings by their first page.
    mappings: BTreeMap<u64, Mapping>,
    /// The rank and the end place of each mapping.
    ranks: BTreeSet<(Rank, u64)>,
    /// The number of mappings that start at a place.
    places: BTreeMap<u64, usize>,
    /// The mappings that have the same aligned place behind them.
    starts: BTreeMap<u64, BTreeSet<Rank>>,
    /// The size of the gap at each key of `starts`, the first rank there, and the key.
    gaps: BTreeSet<(u64, Rank, u64)>,
    created: u64,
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
        let (_, mapping) = self.mappings.range(..=page).next_back().filter(|(_, m)| page < m.end())?;
        let place = (mapping.place + page - mapping.page) << PAGE_SHIFT;
        Some(((place | begin & 0xfff, place | end & 0xfff), mapping))
    }

    fn add(&mut self, page: u64, end: u64, is_executable: bool) {
        let page_count = end - page;
        let place = self.choose_place(page_count);
        let mapping = Mapping { page, page_count, place, is_executable, created: self.created };
        self.created += 1;
        self.mappings.insert(page, mapping);
        self.ranks.insert((mapping.rank(), place + page_count));
        self.change_gaps(place, |layout| *layout.places.entry(place).or_default() += 1);
        self.change_start(mapping.next_start(), |ranks| ranks.insert(mapping.rank()));
    }

    fn remove(&mut self, page: u64) {
        let mapping = self.mappings.remove(&page).expect("a mapping starts at the page");
        self.ranks.remove(&(mapping.rank(), mapping.place + mapping.page_count));
        self.change_start(mapping.next_start(), |ranks| ranks.remove(&mapping.rank()));
        self.change_gaps(mapping.place, |layout| {
            let count = layout.places.get_mut(&mapping.place).expect("the mapping has a place");
            *count -= 1;
            if *count == 0 {
                layout.places.remove(&mapping.place);
            }
        });
    }

    /// Get the entry of `gaps` for a key of `starts`.
    fn get_gap(&self, start: u64) -> Option<(u64, Rank, u64)> {
        let rank = self.starts.get(&start)?.first()?;
        let following = self.places.range(start..).next().map_or(LIMIT, |(place, _)| *place);
        Some((following - start, *rank, start))
    }

    /// Change the mappings that have `start` behind them.
    fn change_start(&mut self, start: u64, change: impl FnOnce(&mut BTreeSet<Rank>) -> bool) {
        if let Some(gap) = self.get_gap(start) {
            self.gaps.remove(&gap);
        }
        let ranks = self.starts.entry(start).or_default();
        change(ranks);
        if ranks.is_empty() {
            self.starts.remove(&start);
        }
        self.gaps.extend(self.get_gap(start));
    }

    /// Change `places` at `place`, and the gaps that end there.
    fn change_gaps(&mut self, place: u64, change: impl FnOnce(&mut Self)) {
        let previous = self.places.range(..place).next_back().map_or(0, |(previous, _)| previous + 1);
        let starts: Vec<u64> = self.starts.range(previous..=place).map(|(start, _)| *start).collect();
        for gap in starts.iter().filter_map(|start| self.get_gap(*start)).collect::<Vec<_>>() {
            self.gaps.remove(&gap);
        }
        change(self);
        let gaps: Vec<_> = starts.iter().filter_map(|start| self.get_gap(*start)).collect();
        self.gaps.extend(gaps);
    }

    fn choose_place(&self, page_count: u64) -> u64 {
        let Some((_, end)) = self.ranks.last() else { return 0 };
        if !self.has_removed {
            return *end;
        }
        // The smallest gap that is large enough.
        let first = (page_count, (Reverse(u64::MAX), 0), 0);
        self.gaps.range(first..).next().map_or(LIMIT, |(_, _, start)| *start)
    }

    /// Take a range out of its mappings, and add it again if it stays.
    fn split(&mut self, begin: u64, end: u64, is_executable: Option<bool>) {
        let (page, end) = (begin >> PAGE_SHIFT, (end >> PAGE_SHIFT) + 1);
        let first = self.mappings.range(..page).next_back().filter(|(_, mapping)| page < mapping.end());
        let changed: Vec<Mapping> =
            first.into_iter().chain(self.mappings.range(page..end)).map(|(_, mapping)| *mapping).collect();
        for mapping in changed {
            let (from, to) = (page.max(mapping.page), end.min(mapping.end()));
            if (from, to) == (mapping.page, mapping.end())
                && let Some(is_executable) = is_executable
            {
                let mapping = self.mappings.get_mut(&mapping.page).expect("the mapping is in the list");
                mapping.is_executable = is_executable;
                continue;
            }
            self.remove(mapping.page);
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

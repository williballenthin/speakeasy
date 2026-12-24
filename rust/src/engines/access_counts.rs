//! The number of memory accesses of the guest.
use std::collections::HashSet;

use indexmap::IndexMap;

const PAGE_SHIFT: u32 = 12;
/// The number of pages that `AccessCounts` finds without a search.
const CACHE_SIZE: usize = 1 << 10;

/// A page number, and the index of its counts.
type CacheEntry = (u64, usize);

const EMPTY: CacheEntry = (u64::MAX, 0);

/// Counts the accesses of each page.
///
/// Some pages hold more than one thing that the owner counts, for example two small allocations. The owner gives these
/// pages to `count_addresses`, and gets the counts of each address in them.
pub struct AccessCounts {
    /// The reads and the writes, by the address of the page or of the access, in the order of the first accesses.
    counts: IndexMap<u64, [u64; 2]>,
    /// The entry of a page is at the low bits of its number.
    cache: Vec<CacheEntry>,
    /// The pages with a count for each address. They are not in the cache.
    exact_pages: HashSet<u64>,
}

impl Default for AccessCounts {
    fn default() -> Self {
        Self { counts: IndexMap::new(), cache: vec![EMPTY; CACHE_SIZE], exact_pages: HashSet::new() }
    }
}

impl AccessCounts {
    pub fn add(&mut self, address: u64, is_write: bool) {
        let page = address >> PAGE_SHIFT;
        let (cached_page, index) = self.cache[page as usize % CACHE_SIZE];
        let index = if cached_page == page { index } else { self.find_index(address) };
        self.counts[index][is_write as usize] += 1;
    }

    #[cold]
    fn find_index(&mut self, address: u64) -> usize {
        let page = address >> PAGE_SHIFT;
        let is_exact = self.exact_pages.contains(&page);
        let entry = self.counts.entry(if is_exact { address } else { page << PAGE_SHIFT });
        let index = entry.index();
        entry.or_default();
        if !is_exact {
            self.cache[page as usize % CACHE_SIZE] = (page, index);
        }
        index
    }

    /// Count each address in a range of pages. `last` is inclusive.
    pub fn count_addresses(&mut self, first: u64, last: u64) {
        for page in first..=last {
            if self.exact_pages.insert(page) {
                self.cache[page as usize % CACHE_SIZE] = EMPTY;
            }
        }
    }

    /// Count the accesses of each page in a range as a whole. `last` is inclusive.
    pub fn count_pages(&mut self, first: u64, last: u64) {
        self.exact_pages.retain(|page| !(first..=last).contains(page));
    }

    /// Hand the counts since the last call to `consume`: an address, the reads and the writes. The address is the start
    /// of the page, but for the pages of `count_addresses` it is the address of the accesses.
    pub fn drain(&mut self, mut consume: impl FnMut(u64, u64, u64)) {
        self.cache.fill(EMPTY);
        for (address, [reads, writes]) in std::mem::take(&mut self.counts) {
            consume(address, reads, writes);
        }
    }
}

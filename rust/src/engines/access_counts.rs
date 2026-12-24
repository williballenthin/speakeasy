//! The number of memory accesses for each address.
use std::collections::HashMap;

const PAGE_SHIFT: u32 = 12;
const PAGE_SIZE: usize = 1 << PAGE_SHIFT;
/// The number of pages that `AccessCounts` finds without a search.
const CACHE_SIZE: usize = 64;

/// The counts of the reads and the writes of each address in a page.
type Page = [[u32; PAGE_SIZE]; 2];

#[derive(Default)]
pub struct AccessCounts {
    pages: Vec<Box<Page>>,
    /// The index in `pages` for each page number.
    indexes: HashMap<u64, usize>,
    /// The page number and its index in `pages`, at the low bits of the page number.
    cache: Vec<(u64, usize)>,
    /// The addresses, in the order of their first access.
    order: Vec<(u64, bool)>,
    /// The counts that do not fit in a page, in units of 2^32.
    overflows: HashMap<(u64, bool), u64>,
}

impl AccessCounts {
    pub fn is_empty(&self) -> bool {
        self.order.is_empty()
    }

    pub fn add(&mut self, address: u64, is_write: bool) {
        let number = address >> PAGE_SHIFT;
        let index = match self.cache.get(number as usize % CACHE_SIZE) {
            Some((cached, index)) if *cached == number => *index,
            _ => self.find_page(number),
        };
        let count = &mut self.pages[index][is_write as usize][address as usize % PAGE_SIZE];
        if *count == 0 && !self.overflows.contains_key(&(address, is_write)) {
            self.order.push((address, is_write));
        }
        *count = count.wrapping_add(1);
        if *count == 0 {
            *self.overflows.entry((address, is_write)).or_default() += 1;
        }
    }

    #[cold]
    fn find_page(&mut self, number: u64) -> usize {
        let index = *self.indexes.entry(number).or_insert_with(|| {
            let page = vec![[0; PAGE_SIZE]; 2].into_boxed_slice().try_into().expect("two arrays");
            self.pages.push(page);
            self.pages.len() - 1
        });
        self.cache.resize(CACHE_SIZE, (u64::MAX, 0));
        self.cache[number as usize % CACHE_SIZE] = (number, index);
        index
    }

    /// Hand each address, whether the accesses are writes, and their number to `consume`, and forget them.
    pub fn drain(&mut self, consume: &mut impl FnMut(u64, bool, u64)) {
        for (address, is_write) in &self.order {
            let page = &self.pages[self.indexes[&(address >> PAGE_SHIFT)]];
            let low = page[*is_write as usize][*address as usize % PAGE_SIZE] as u64;
            let high = self.overflows.get(&(*address, *is_write)).copied().unwrap_or(0);
            consume(*address, *is_write, high << 32 | low);
        }
        *self = Self::default();
    }
}

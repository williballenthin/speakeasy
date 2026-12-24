//! Tests of the index of the memory maps.
use rand_mt::Mt;
use speakeasy::{
    memmgr::{MemMap, MemMaps},
    shared::Shared,
};

/// The end of the addresses of the test. It is small, so that many maps overlap.
const LIMIT: u32 = 64;

/// Find the maps with a scan in the order of the allocations, which defines the results of the index.
fn find_all<'a>(
    maps: &'a [Shared<MemMap>],
    is_match: impl Fn(&MemMap) -> bool + 'a,
) -> Vec<&'a Shared<MemMap>> {
    maps.iter().filter(|map| is_match(&map.borrow())).collect()
}

/// Give each map a name, in an order that does not depend on the order of `maps`.
fn get_sorted_names(maps: Vec<&Shared<MemMap>>) -> Vec<String> {
    let mut names: Vec<String> = maps.into_iter().map(|map| format!("{map:?}")).collect();
    names.sort();
    names
}

#[test]
fn index_gives_the_results_of_a_scan() {
    let mut random = Mt::new(1);
    let mut next = |end: u32| (random.next_u32() % end) as u64;
    let mut index = MemMaps::default();
    let mut maps: Vec<Shared<MemMap>> = Vec::new();
    for _ in 0..5000 {
        if maps.len() < 12 && next(2) == 0 {
            let base = next(LIMIT);
            let map = Shared::new(MemMap::new(base, next(12), None, None, base & !7, 8));
            maps.push(map.clone());
            index.push(map);
        } else if !maps.is_empty() {
            let map = maps.remove(next(maps.len() as u32) as usize);
            index.remove(&map);
        }

        assert_eq!(index.to_vec(), maps);
        for address in 0..=LIMIT as u64 {
            let owner = find_all(&maps, |map| map.contains(address)).first().copied();
            assert_eq!(index.get(address), owner, "address {address}");
            let block = find_all(&maps, |map| map.block_base == address);
            assert_eq!(index.get_block(address).collect::<Vec<_>>(), block, "block {address}");
        }
        let start = next(LIMIT);
        let end = start + next(16);
        let expected = find_all(&maps, |map| map.base < end && start < map.base + map.size);
        let found = index.get_in_range(start, end).collect();
        assert_eq!(get_sorted_names(found), get_sorted_names(expected), "range {start}..{end}");
    }
}

//! The mapped and reserved memory of the emulator.
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use rustc_hash::FxHashMap;

use crate::{
    common::{HookKind, InvalidAccess, PERM_MEM_EXEC, PERM_MEM_READ, PERM_MEM_RWX},
    engines::icicle_eng::Region,
    errors::{EmuError, Result},
    report::MemoryRegion,
    shared::Shared,
    windows::{objman::Process, winemu::WindowsEmulator},
};

pub const PAGE_SIZE: u64 = 0x1000;
pub const ALLOCATION_GRANULARITY: u64 = 0x10000;

/// The protection of `size` bytes at `offset` in a map.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RegionProtection {
    pub offset: u64,
    pub size: u64,
    pub perms: u32,
}

/// Get the protection of each region of a map of `size` bytes.
///
/// Each boundary of a part of `protections` starts a region. The last part that contains a region gives its
/// permissions. A part outside the map is an error.
pub fn get_protection_regions(
    size: u64,
    perms: u32,
    protections: &[RegionProtection],
) -> Result<Vec<RegionProtection>> {
    let mut points = BTreeSet::from([0, size]);
    for part in protections {
        let end = part.offset.checked_add(part.size).filter(|end| *end <= size);
        let Some(end) = end else {
            crate::bail!(
                Value,
                "protection 0x{:x}+0x{:x} is outside the map of 0x{size:x} bytes",
                part.offset,
                part.size
            );
        };
        if part.size != 0 {
            points.extend([part.offset, end]);
        }
    }
    let bounds: Vec<u64> = points.into_iter().collect();
    let regions = bounds.windows(2).map(|bounds| {
        let [start, end] = [bounds[0], bounds[1]];
        let part = protections.iter().rfind(|part| part.offset <= start && end <= part.offset + part.size);
        RegionProtection { offset: start, size: end - start, perms: part.map_or(perms, |part| part.perms) }
    });
    Ok(regions.collect())
}

/// One allocation, such as a heap block, a pool block or an image.
///
/// Allocations smaller than a page share a page block. `block_base` and `block_size` give the block that holds the
/// allocation.
#[derive(Clone, Debug)]
pub struct MemMap {
    pub base: u64,
    pub size: u64,
    pub tag: Option<String>,
    /// The permissions, or `None` for a reserved range that has none.
    pub prot: Option<u32>,
    pub flags: u32,
    pub shared: bool,
    pub free: bool,
    pub process: Option<Shared<Process>>,
    pub block_base: u64,
    pub block_size: u64,
    /// The regions of the map in the report of the last run.
    pub reported: Option<ReportedRegions>,
}

/// The regions of a map in the report, and the state of the map that they show. The runs share the regions that did not
/// change.
#[derive(Clone, Debug)]
pub struct ReportedRegions {
    pub prot: Option<u32>,
    pub is_free: bool,
    pub regions: Vec<Arc<MemoryRegion>>,
}

impl MemMap {
    pub fn new(
        base: u64,
        size: u64,
        tag: Option<&str>,
        prot: Option<u32>,
        block_base: u64,
        block_size: u64,
    ) -> Self {
        let tag = tag.map(|tag| {
            let suffix = format!(".0x{base:x}");
            let tag = if tag.is_empty() || tag.contains(&suffix) {
                tag.to_owned()
            } else {
                format!("{tag}{suffix}")
            };
            tag.replace(['\\', '?', '[', ']', ':'], "_")
        });
        Self {
            base,
            size,
            tag,
            prot,
            flags: 0,
            shared: false,
            free: false,
            process: None,
            block_base,
            block_size,
            reported: None,
        }
    }

    /// Get whether the allocation contains an address.
    pub fn contains(&self, address: u64) -> bool {
        address >= self.base && address - self.base < self.size
    }

    /// Get the tag without the `.0x<base>` suffix, or `None` if the allocation has no tag.
    pub fn get_tag_without_address(&self) -> Option<String> {
        let suffix = format!(".0x{:x}", self.base);
        let tag = self.tag.as_deref()?;
        Some(tag.strip_suffix(&suffix).unwrap_or(tag)).filter(|tag| !tag.is_empty()).map(str::to_owned)
    }

    /// Get the tag, or an empty string if the allocation has no tag.
    pub fn get_tag(&self) -> &str {
        self.tag.as_deref().unwrap_or("")
    }
}

/// The position of a map in the order of the allocations.
pub type MapId = u64;

/// The mapped allocations, in the order of the allocations.
///
/// Two allocations can overlap, for example after the emulator unmapped the pages of one and kept its `MemMap`. The
/// oldest allocation that contains an address then owns the address. The base, the size and the block of a map in the
/// collection do not change.
#[derive(Debug, Default)]
pub struct MemMaps {
    maps: BTreeMap<MapId, Shared<MemMap>>,
    next_id: MapId,
    /// The maps that overlapped no other map when they were added, by base: the size and the map. An overlap of such a
    /// map is with a newer map, so it owns each address that it contains.
    disjoint: BTreeMap<u64, (u64, Shared<MemMap>)>,
    /// The other maps, the oldest first.
    overlapping: Vec<Shared<MemMap>>,
    /// The maps of each block, by the base of the block.
    blocks: FxHashMap<u64, Vec<MapId>>,
}

impl MemMaps {
    pub fn iter(&self) -> impl DoubleEndedIterator<Item = &Shared<MemMap>> {
        self.maps.values()
    }

    pub fn to_vec(&self) -> Vec<Shared<MemMap>> {
        self.iter().cloned().collect()
    }

    /// Get the position that the next allocation gets.
    pub fn get_next_id(&self) -> MapId {
        self.next_id
    }

    /// Get the allocations from the position `first` on.
    pub fn get_since(&self, first: MapId) -> impl Iterator<Item = &Shared<MemMap>> {
        self.maps.range(first..).map(|(_, map)| map)
    }

    /// Get the allocation that owns an address.
    pub fn get(&self, address: u64) -> Option<&Shared<MemMap>> {
        if let Some((base, (size, map))) = self.disjoint.range(..=address).next_back()
            && address - base < *size
        {
            return Some(map);
        }
        self.overlapping.iter().find(|map| map.borrow().contains(address))
    }

    /// Get the allocations that have an address from `start` to `end`, without `end`, in no specific order.
    pub fn get_in_range(&self, start: u64, end: u64) -> impl Iterator<Item = &Shared<MemMap>> {
        let first = self.disjoint.range(..=start).next_back().map_or(start, |(base, _)| *base);
        let disjoint = self.disjoint.range(first..end.max(first)).map(|(_, (_, map))| map);
        disjoint.chain(&self.overlapping).filter(move |map| {
            let map = map.borrow();
            map.base < end && start < map.base.saturating_add(map.size)
        })
    }

    /// Add an allocation as the newest one.
    pub fn push(&mut self, map: Shared<MemMap>) {
        let (base, size, block_base) = {
            let map = map.borrow();
            (map.base, map.size, map.block_base)
        };
        self.blocks.entry(block_base).or_default().push(self.next_id);
        self.maps.insert(self.next_id, map.clone());
        self.next_id += 1;
        if size == 0 || self.get_in_range(base, base.saturating_add(size)).next().is_some() {
            self.overlapping.push(map);
        } else {
            self.disjoint.insert(base, (size, map));
        }
    }

    pub fn remove(&mut self, map: &Shared<MemMap>) {
        let block_base = map.borrow().block_base;
        let Some(ids) = self.blocks.get_mut(&block_base) else { return };
        let Some(index) = ids.iter().position(|id| self.maps.get(id) == Some(map)) else { return };
        let id = ids.remove(index);
        if ids.is_empty() {
            self.blocks.remove(&block_base);
        }
        self.maps.remove(&id);
        let base = map.borrow().base;
        if self.disjoint.get(&base).is_some_and(|(_, other)| other == map) {
            self.disjoint.remove(&base);
        } else {
            self.overlapping.retain(|other| other != map);
        }
    }

    /// Get the allocations of the block at `block_base`.
    pub fn get_block(&self, block_base: u64) -> impl Iterator<Item = &Shared<MemMap>> {
        self.blocks.get(&block_base).into_iter().flatten().map(|id| &self.maps[id])
    }
}

/// The parameters of `WindowsEmulator::mem_map` that have a default value.
#[derive(Clone, Debug)]
pub struct MapOptions<'a> {
    /// The address where the search for free memory starts. `None` selects the allocation base, and puts an allocation
    /// smaller than a page into the shared page block.
    pub base: Option<u64>,
    /// The protection that the guest asked for.
    pub perms: u32,
    pub tag: Option<&'a str>,
    pub flags: u32,
    pub shared: bool,
    pub process: Option<Shared<Process>>,
    /// See `WindowsEmulator::get_native_perms`.
    pub dep: bool,
    /// A different protection for parts of a page-aligned map.
    pub protections: &'a [RegionProtection],
}

impl Default for MapOptions<'_> {
    fn default() -> Self {
        Self {
            base: None,
            perms: PERM_MEM_RWX,
            tag: None,
            flags: 0,
            shared: false,
            process: None,
            dep: true,
            protections: &[],
        }
    }
}

/// The state of the memory manager.
#[derive(Debug)]
pub struct MemoryManager {
    pub maps: MemMaps,
    pub mem_reserves: Vec<Shared<MemMap>>,
    block_base: u64,
    block_size: u64,
    block_offset: u64,
    // Windows never maps the first 64 KB, so a null pointer plus a small offset faults
    alloc_base: u64,
    /// The Data Execution Prevention (DEP) state of the emulation. Without DEP, code can run from every readable page.
    /// See `WindowsEmulator::get_native_perms`.
    pub dep_enabled: bool,
}

impl Default for MemoryManager {
    fn default() -> Self {
        Self {
            maps: MemMaps::default(),
            mem_reserves: Vec::new(),
            block_base: 0,
            block_size: 0,
            block_offset: 0,
            alloc_base: ALLOCATION_GRANULARITY,
            dep_enabled: true,
        }
    }
}

impl MemoryManager {
    fn set_alloc_base(&mut self, base: u64) -> u64 {
        // Start a new shared block for small allocations, so that they also come from the current search base.
        self.block_base = 0;
        self.block_offset = 0;
        std::mem::replace(&mut self.alloc_base, base)
    }

    /// Get the mapped allocation that contains an address.
    pub fn get_address_map(&self, address: u64) -> Option<Shared<MemMap>> {
        self.maps.get(address).cloned()
    }

    /// Get the reserved range that contains an address.
    pub fn get_reserve_map(&self, address: u64) -> Option<Shared<MemMap>> {
        self.mem_reserves.iter().find(|map| map.borrow().contains(address)).cloned()
    }
}

/// Create the error of a failed access of the emulator to guest memory.
fn memory_error(access: InvalidAccess, address: u64, size: usize) -> EmuError {
    EmuError::Memory { access, address, size: size as u64 }
}

fn engine_error(error: anyhow::Error) -> EmuError {
    EmuError::Engine(error.to_string())
}

impl WindowsEmulator {
    /// Start the search for free memory at `base` for the allocations of `body` that give no address.
    pub fn allocations_from<T>(&mut self, base: u64, body: impl FnOnce(&mut Self) -> T) -> T {
        let previous = self.memory.set_alloc_base(base);
        let result = body(self);
        self.memory.set_alloc_base(previous);
        result
    }

    fn hook_mem_map_dispatch(&mut self, map: &Shared<MemMap>) -> Result<()> {
        let MemMap { base, size, tag, prot, flags, .. } = map.borrow().clone();
        for id in self.get_hook_ids(|kind| matches!(kind, HookKind::MapMem(_))) {
            if let Some(hook) = self.get_enabled_hook(id)
                && let HookKind::MapMem(callback) = &hook.kind
                && hook.begin <= base
                && (hook.end == 0 || hook.end > base)
            {
                (callback.borrow_mut())(self, base, size, tag.as_deref(), prot.unwrap_or(0), flags)?;
            }
        }
        Ok(())
    }

    /// Get the permissions that the engine gives to memory that has the protection `perms`.
    ///
    /// With DEP off, the processor does not apply the no-execute bit to the pages of the process, so code can run from
    /// every readable page, for example a `PAGE_READWRITE` section or heap block, or the `PAGE_READONLY` PE header. The
    /// engine gets execute permission on these pages. `dep` is false for memory that must keep its protection, such as
    /// the synthetic modules.
    pub fn get_native_perms(&self, perms: u32, dep: bool) -> u32 {
        if dep && !self.memory.dep_enabled && perms & PERM_MEM_READ != 0 {
            perms | PERM_MEM_EXEC
        } else {
            perms
        }
    }

    /// Map memory and return its address.
    ///
    /// If `base` is `None` and `size` is smaller than a page, the allocation goes into the shared page block, which the
    /// emulator maps RWX. Otherwise the emulator maps a page-aligned range at or after `base`.
    ///
    /// The result is `EmuError::OutOfMemory` if no free range fits below the address limit.
    pub fn mem_map(&mut self, size: u64, options: MapOptions) -> Result<u64> {
        let MapOptions { base, perms, tag, flags, shared, mut process, dep, protections } = options;
        if process.is_none() && tag.is_some_and(|tag| !tag.is_empty() && !tag.starts_with("emu")) {
            process = self.get_current_process();
        }
        let create = |base, size, block_base, block_size| {
            let map = MemMap::new(base, size, tag, Some(perms), block_base, block_size);
            Shared::new(MemMap { flags, shared, process, ..map })
        };

        if base.is_none() && size < PAGE_SIZE && size != 0 {
            let size = size + 0x10 - size % 0x10;
            let memory = &self.memory;
            if memory.block_base == 0 || memory.block_offset + size > PAGE_SIZE {
                let (block_base, block_size) = self.get_valid_ranges(PAGE_SIZE, None, None)?;
                self.prepare_mapping_change(block_base, block_size);
                self.emu_eng.mem_map(block_base, block_size, PERM_MEM_RWX).map_err(engine_error)?;
                self.emu_eng.count_addresses(block_base, block_size);
                let memory = &mut self.memory;
                (memory.block_base, memory.block_size, memory.block_offset) = (block_base, block_size, 0);
            }
            // The guest can access memory of the block that has no allocation yet.
            self.record_traces();
            let memory = &mut self.memory;
            let base = memory.block_base + memory.block_offset;
            memory.block_offset += size;
            let map = create(base, size, memory.block_base, memory.block_size);
            memory.maps.push(map.clone());
            self.hook_mem_map_dispatch(&map)?;
            return Ok(base);
        }

        let (base, size) = self.get_valid_ranges(size, base, None)?;
        let map = create(base, size, base, self.memory.block_size.max(size));
        self.prepare_mapping_change(base, size);
        for region in get_protection_regions(size, perms, protections)? {
            let perms = self.get_native_perms(region.perms, dep);
            self.emu_eng.mem_map(base + region.offset, region.size, perms).map_err(engine_error)?;
        }
        self.memory.maps.push(map.clone());
        self.hook_mem_map_dispatch(&map)?;
        Ok(base)
    }

    /// Map RWX memory with a tag, at an address that the emulator selects.
    pub fn mem_alloc(&mut self, size: u64, tag: &str) -> Result<u64> {
        self.mem_map(size, MapOptions { tag: Some(tag), ..Default::default() })
    }

    /// Mark the allocation at `base` as free.
    ///
    /// When all allocations in its block are free, unmap the block, unless the config keeps freed memory.
    pub fn mem_free(&mut self, base: u64) -> Result<()> {
        let Some(map) = self.get_address_map(base) else { return Ok(()) };
        map.borrow_mut().free = true;
        if self.config.memory.freed_regions {
            return Ok(());
        }
        let (block_base, block_size) = {
            let map = map.borrow();
            (map.block_base, map.block_size)
        };
        if self.memory.maps.get_block(block_base).all(|map| map.borrow().free) {
            self.memory.block_base = 0;
            self.mem_unmap(block_base, block_size)?;
            let maps: Vec<_> = self.memory.maps.get_block(block_base).cloned().collect();
            for map in &maps {
                self.memory.maps.remove(map);
            }
        }
        Ok(())
    }

    /// Unmap a range in the engine. The `MemMap` objects of the range stay.
    pub fn mem_unmap(&mut self, base: u64, size: u64) -> Result<()> {
        self.prepare_mapping_change(base, size);
        self.emu_eng.mem_unmap(base, size).map_err(engine_error)
    }

    /// Finish the counts and drop the reported regions that a change of the mapping of a range ends.
    fn prepare_mapping_change(&mut self, base: u64, size: u64) {
        self.record_traces();
        for map in self.memory.maps.get_in_range(base, base.saturating_add(size)) {
            map.borrow_mut().reported = None;
        }
    }

    /// Read bytes from guest memory, whatever its protection is.
    pub fn mem_read(&mut self, address: u64, size: usize) -> Result<Vec<u8>> {
        // Do not allocate a buffer for a size that the guest gives and that no memory has.
        if size as u64 > PAGE_SIZE && !self.is_range_mapped(address, size as u64) {
            return Err(memory_error(InvalidAccess::Read, address, size));
        }
        let mut data = vec![0; size];
        self.mem_read_into(address, &mut data)?;
        Ok(data)
    }

    pub fn mem_read_into(&mut self, address: u64, buffer: &mut [u8]) -> Result<()> {
        let size = buffer.len();
        self.emu_eng
            .mem_read_into(address, buffer)
            .map_err(|_| memory_error(InvalidAccess::Read, address, size))
    }

    /// Read an array of bytes, for example for `u32::from_le_bytes`.
    pub fn mem_read_array<const N: usize>(&mut self, address: u64) -> Result<[u8; N]> {
        let mut data = [0; N];
        self.mem_read_into(address, &mut data)?;
        Ok(data)
    }

    fn is_range_mapped(&self, address: u64, size: u64) -> bool {
        let Some(end) = address.checked_add(size) else { return false };
        let mut next = address;
        for region in self.emu_eng.mem_regions(address) {
            if region.begin > next {
                return false;
            }
            next = region.end.saturating_add(1);
            if next >= end {
                return true;
            }
        }
        false
    }

    /// Write bytes in the engine only. `mem_write` also tells the watches of the dynamic code regions.
    pub(crate) fn mem_write_engine(&mut self, address: u64, data: &[u8]) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        self.emu_eng
            .mem_write(address, data)
            .map_err(|_| memory_error(InvalidAccess::Write, address, data.len()))
    }

    /// Change the protection of a range. See `get_native_perms` for `dep`.
    pub fn mem_protect_with(&mut self, address: u64, size: u64, perms: u32, dep: bool) -> Result<()> {
        let perms = self.get_native_perms(perms, dep);
        self.emu_eng.mem_protect(address, size, perms).map_err(engine_error)
    }

    pub fn mem_protect(&mut self, address: u64, size: u64, perms: u32) -> Result<()> {
        self.mem_protect_with(address, size, perms, true)
    }

    /// Get the mapped allocation that contains an address.
    pub fn get_address_map(&self, address: u64) -> Option<Shared<MemMap>> {
        self.memory.get_address_map(address)
    }

    /// Get the reserved range that contains an address.
    pub fn get_reserve_map(&self, address: u64) -> Option<Shared<MemMap>> {
        self.memory.get_reserve_map(address)
    }

    /// Get whether an address is in a mapped allocation or a reserved range.
    pub fn is_address_valid(&self, address: u64) -> bool {
        self.memory.maps.get(address).is_some() || self.get_reserve_map(address).is_some()
    }

    /// Get the tag of the allocation that contains an address.
    pub fn get_address_tag(&self, address: u64) -> Option<String> {
        self.get_address_map(address)?.borrow().tag.clone()
    }

    /// Reserve a range without a map, so that other allocations do not use it, and return its address.
    pub fn mem_reserve(
        &mut self,
        size: u64,
        base: Option<u64>,
        perms: Option<u32>,
        tag: Option<&str>,
        flags: u32,
        shared: bool,
    ) -> Result<u64> {
        let (base, size) = match base {
            Some(base) => (base, size),
            None => self.get_valid_ranges(size, None, None)?,
        };
        let map = MemMap::new(base, size, tag, perms, base, self.memory.block_size);
        self.memory.mem_reserves.push(Shared::new(MemMap { flags, shared, ..map }));
        Ok(base)
    }

    /// Release the reserved range at `base` without a map.
    pub fn mem_unreserve(&mut self, base: u64) {
        self.memory.mem_reserves.retain(|map| map.borrow().base != base);
    }

    /// Get the mapped allocations.
    pub fn get_mem_maps(&self) -> &MemMaps {
        &self.memory.maps
    }

    /// Map the reserved range at `mapped_base` with its permissions and tag, and return its address.
    pub fn mem_map_reserve(&mut self, mapped_base: u64) -> Result<Option<u64>> {
        let index = self.memory.mem_reserves.iter().position(|map| map.borrow().base == mapped_base);
        let Some(index) = index else { return Ok(None) };
        let MemMap { base, size, tag, prot, .. } = self.memory.mem_reserves.remove(index).borrow().clone();
        let perms = prot.unwrap_or(PERM_MEM_RWX);
        self.mem_map(size, MapOptions { base: Some(base), perms, tag: tag.as_deref(), ..Default::default() })
            .map(Some)
    }

    /// Get the mapped regions of the engine.
    pub fn get_mem_regions(&self) -> Vec<Region> {
        self.emu_eng.mem_regions(0).collect()
    }

    /// Get the engine region that holds `address`.
    pub fn get_mem_region(&self, address: u64) -> Option<Region> {
        self.emu_eng.get_region(address)
    }

    /// Get the first free range at or after `address` that has no mapped or reserved page and that is not reserved for
    /// the emulator.
    ///
    /// `alignment` is a power of two, the page size by default. `address` is the allocation base by default. The result
    /// is the base and the page-aligned size of the range, or `EmuError::OutOfMemory` if the range would cross the
    /// address limit.
    pub fn find_valid_range(
        &self,
        size: u64,
        address: Option<u64>,
        alignment: Option<u64>,
    ) -> Result<(u64, u64)> {
        let align_mask = alignment.unwrap_or(PAGE_SIZE) as u128 - 1;
        let align = |address: u128| (address + align_mask) & !align_mask;
        let address = address.unwrap_or(self.memory.alloc_base);
        let mut base = align((address - address % PAGE_SIZE) as u128);
        let total = (size as u128).max(1).next_multiple_of(PAGE_SIZE as u128);

        let start = u64::try_from(base).unwrap_or(u64::MAX);
        let mut reserves: Vec<(u128, u128)> = self
            .memory
            .mem_reserves
            .iter()
            .map(|map| {
                let map = map.borrow();
                (map.base as u128, map.base as u128 + (map.size as u128).next_multiple_of(PAGE_SIZE as u128))
            })
            .collect();
        reserves.sort_unstable();
        let mut reserves = reserves.into_iter().peekable();
        let mut regions = self
            .emu_eng
            .mem_regions(start)
            .map(|region| (region.begin as u128, region.end as u128 + 1))
            .peekable();
        loop {
            let next = match (regions.peek(), reserves.peek()) {
                (Some(region), Some(reserve)) if reserve < region => reserves.next(),
                (Some(_), _) => regions.next(),
                (None, _) => reserves.next(),
            };
            let Some((begin, end)) = next else { break };
            if end <= base || begin == end {
                continue;
            }
            if begin >= base + total {
                break;
            }
            base = align(end);
        }

        if let Some(limit) = self.get_address_limit()
            && address < limit
            && (limit as u128) < base + total
        {
            crate::bail!(OutOfMemory, "no free range of 0x{total:x} bytes below 0x{limit:x}");
        }
        match (u64::try_from(base), u64::try_from(total)) {
            (Ok(base), Ok(total)) => Ok((base, total)),
            _ => crate::bail!(Engine, "no free range of 0x{total:x} bytes"),
        }
    }
}

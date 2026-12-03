use core::alloc::{GlobalAlloc, Layout};
use core::{ptr, slice};

use crate::sync::Mutex;

const ALIGN: usize = 4096;
const MIN_BLOCK: usize = 32;

// Each power-of-two region has a binary buddy tree, indexed from 1. A zero
// node is wholly free, a one is occupied, and larger values encode the
// largest free block below the node.
fn available(node: u8, level: u8) -> u8 {
    if node == 0 { level } else { node - 1 }
}

fn update_parents(tree: &mut [u8], mut node: usize, mut level: u8) {
    while node > 1 {
        node /= 2;
        let [left, right] = [tree[2 * node], tree[2 * node + 1]];
        tree[node] = if left == 0 && right == 0 {
            0
        } else {
            1 + available(left, level).max(available(right, level))
        };
        level += 1;
    }
}

fn take(tree: &mut [u8], block: usize) -> Option<usize> {
    let mut level = tree.len().ilog2() as u8;
    let wanted = (block / MIN_BLOCK).ilog2() as u8 + 1;
    if available(tree[1], level) < wanted {
        return None;
    }
    let mut node = 1;
    while level > wanted {
        level -= 1;
        node *= 2;
        if available(tree[node], level) < wanted {
            node += 1;
        }
    }
    tree[node] = 1;
    update_parents(tree, node, level);
    let first_at_level = tree.len() >> level;
    Some((node - first_at_level) * block)
}

fn release(tree: &mut [u8], block: usize, offset: usize) {
    let level = (block / MIN_BLOCK).ilog2() as u8 + 1;
    let node = (tree.len() >> level) + offset / block;
    tree[node] = 0;
    update_parents(tree, node, level);
}

fn block_size(layout: Layout) -> Option<usize> {
    // Every block at least ALIGN bytes long starts on an ALIGN boundary.
    // Reserve enough extra space to round its address up for larger alignments.
    layout
        .size()
        .checked_add(layout.align().saturating_sub(ALIGN))?
        .max(layout.align())
        .max(MIN_BLOCK)
        .checked_next_power_of_two()
}

// The arena and, right after it, its trees: memory handed over once at boot. The arena
// is two power-of-two regions, the first `first` bytes long and the second the rest.
struct Region {
    arena: *mut u8,
    trees: &'static mut [u8],
    first: usize,
    // Bytes in allocated blocks, including rounding to a power of two.
    used: usize,
}

// SAFETY: The region is owned by the heap, and its mutex serializes all access.
unsafe impl Send for Region {}

impl Region {
    fn split_trees(&mut self) -> (&mut [u8], &mut [u8]) {
        self.trees.split_at_mut(2 * self.first / MIN_BLOCK)
    }
}

// Allocations fail until init hands the heap its memory.
pub(crate) struct Heap {
    region: Mutex<Option<Region>>,
}

impl Heap {
    pub(crate) const fn new() -> Self {
        Self {
            region: Mutex::new(None),
        }
    }

    /// Bytes that a heap of `size` bytes takes, arena and trees together.
    pub(crate) const fn footprint(size: usize) -> usize {
        size + 2 * size / MIN_BLOCK
    }

    /// The largest heap size, a sum of two powers of two, whose footprint fits in `bytes`.
    pub(crate) fn fit(bytes: usize) -> Option<usize> {
        let budget = bytes / (MIN_BLOCK + 2) * MIN_BLOCK;
        let first = 1 << budget.checked_ilog2()?;
        let size = match budget - first {
            rest if rest >= MIN_BLOCK => first + (1 << rest.ilog2()),
            _ => first,
        };
        Self::first(size).map(|_| size)
    }

    // The first region of a heap of `size` bytes, if the size is a valid sum of two powers
    // of two and the second region starts on an ALIGN boundary.
    fn first(size: usize) -> Option<usize> {
        let first = size.checked_next_power_of_two()? / 2;
        let second = size - first;
        (first.is_multiple_of(ALIGN) && second.is_power_of_two() && second >= MIN_BLOCK)
            .then_some(first)
    }

    /// # Safety
    /// `memory` must be ALIGN-aligned, valid for `footprint(size)` bytes and owned by the heap
    /// forever. `size` must come from `fit`.
    pub(crate) unsafe fn init(&self, memory: *mut u8, size: usize) {
        let first = Self::first(size).expect("unsupported heap size");
        // SAFETY: The caller hands over the footprint, and the trees follow the arena.
        let trees = unsafe { slice::from_raw_parts_mut(memory.add(size), 2 * size / MIN_BLOCK) };
        trees.fill(0);
        *self.region.lock() = Some(Region {
            arena: memory,
            trees,
            first,
            used: 0,
        });
    }

    /// Checks the two buddy-tree roots without allocating or walking the arena.
    fn has_free_block(&self, bytes: usize) -> bool {
        debug_assert!(bytes >= MIN_BLOCK && bytes.is_power_of_two());
        let mut guard = self.region.lock();
        let Some(region) = guard.as_mut() else {
            return false;
        };
        let (first, second) = region.split_trees();
        let wanted = (bytes / MIN_BLOCK).ilog2() as u8 + 1;
        [first, second]
            .iter()
            .any(|tree| available(tree[1], tree.len().ilog2() as u8) >= wanted)
    }

    fn used(&self) -> usize {
        self.region.lock().as_ref().map_or(0, |region| region.used)
    }

    // Each MIN_BLOCK of arena has two tree bytes.
    #[cfg_attr(test, allow(dead_code))]
    fn size(&self) -> usize {
        self.region
            .lock()
            .as_ref()
            .map_or(0, |region| region.trees.len() / 2 * MIN_BLOCK)
    }
}

// SAFETY: alloc rounds each layout to a sufficiently large, aligned block.
// Both operations hold the same lock and never allocate recursively.
unsafe impl GlobalAlloc for Heap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let Some(block) = block_size(layout) else {
            return ptr::null_mut();
        };
        let mut guard = self.region.lock();
        let Some(region) = guard.as_mut() else {
            return ptr::null_mut();
        };
        let start = region.first;
        let (first, second) = region.split_trees();
        let Some(offset) = take(first, block).or_else(|| take(second, block).map(|n| start + n))
        else {
            return ptr::null_mut();
        };
        region.used += block;
        let base = region.arena.wrapping_add(offset);
        base.wrapping_add(base.align_offset(layout.align()))
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        let block = block_size(layout).unwrap();
        let mut guard = self.region.lock();
        let region = guard.as_mut().unwrap();
        region.used -= block;
        let offset = ptr.addr() - region.arena.addr();
        let start = region.first;
        let (first, second) = region.split_trees();
        if offset < start {
            release(first, block, offset);
        } else {
            release(second, block, offset - start);
        }
    }
}

/// Rust allocations of the relay.
#[cfg(not(test))]
#[global_allocator]
pub(crate) static RELAY: Heap = Heap::new();

/// lwIP's packet buffers, TCP state and the network device's rings, through the C allocator.
#[cfg(not(test))]
pub(crate) static NETWORK: Heap = Heap::new();

/// Leave working space for parsing a maximum-size message, serializing its replies,
/// and releasing sessions. A contiguous block also accounts for heap fragmentation.
/// A 256 KiB REQ of one-letter tag values parses into 64 Ki strings, about 5 MiB with
/// their vector's growth.
#[cfg(not(test))]
pub(crate) fn under_pressure() -> bool {
    !RELAY.has_free_block(8 * 1024 * 1024)
}

/// Bytes in allocated blocks of the relay heap.
#[cfg(not(test))]
pub(crate) fn used() -> usize {
    RELAY.used()
}

/// Bytes in the relay heap's arena.
#[cfg(not(test))]
pub(crate) fn capacity() -> usize {
    RELAY.size()
}

// C callers pass no size to free, so each block starts with its length.
#[cfg(not(test))]
const HEADER: usize = 16;

#[cfg(not(test))]
fn c_layout(size: usize) -> Option<Layout> {
    Layout::from_size_align(size.checked_add(HEADER)?, HEADER).ok()
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
extern "C" fn malloc(size: usize) -> *mut u8 {
    let Some(layout) = c_layout(size) else {
        return ptr::null_mut();
    };
    // SAFETY: The layout is nonempty.
    let block = unsafe { NETWORK.alloc(layout) };
    if block.is_null() {
        return block;
    }
    // SAFETY: The block holds the header and `size` bytes after it.
    unsafe {
        block.cast::<usize>().write(size);
        block.add(HEADER)
    }
}

#[cfg(not(test))]
#[unsafe(no_mangle)]
extern "C" fn calloc(count: usize, size: usize) -> *mut u8 {
    let Some(bytes) = count.checked_mul(size) else {
        return ptr::null_mut();
    };
    let memory = malloc(bytes);
    if !memory.is_null() {
        // SAFETY: malloc returned `bytes` writable bytes.
        unsafe { memory.write_bytes(0, bytes) };
    }
    memory
}

/// # Safety
/// `memory` is null or came from malloc or calloc and has not been freed.
#[cfg(not(test))]
#[unsafe(no_mangle)]
unsafe extern "C" fn free(memory: *mut u8) {
    if memory.is_null() {
        return;
    }
    // SAFETY: malloc stored the size in the header just before the caller's bytes.
    unsafe {
        let block = memory.sub(HEADER);
        let layout = c_layout(block.cast::<usize>().read()).unwrap();
        NETWORK.dealloc(block, layout);
    }
}

/// Sizes the relay and network heaps for free ranges of the given lengths. The relay heap goes
/// in the longest range and the network heap in the longest one left after it. The relay heap
/// takes the largest size that leaves an eighth of all free memory outside it and room for a
/// network heap of at least `min_network` bytes. Memory outside those two ranges stays unused.
pub(crate) fn split(lengths: &[usize], min_network: usize) -> Option<(usize, usize)> {
    let (index, &longest) = lengths.iter().enumerate().max_by_key(|&(_, length)| length)?;
    let (before, after) = (&lengths[..index], &lengths[index + 1..]);
    let others = before.iter().chain(after).copied().max().unwrap_or(0);
    let total: usize = lengths.iter().sum();
    let mut relay = Heap::fit(longest.min(total - total / 8))?;
    loop {
        // The kernel carves whole pages, so the relay heap's last page is not left over.
        let rest = longest - Heap::footprint(relay).next_multiple_of(ALIGN);
        if let Some(network) = Heap::fit(rest.max(others)).filter(|&size| size >= min_network) {
            return Some((relay, network));
        }
        relay = Heap::fit(Heap::footprint(relay) - 1)?;
    }
}

#[cfg(test)]
pub(crate) fn under_pressure() -> bool {
    false // Unit tests use the host allocator.
}

#[cfg(test)]
pub(crate) fn used() -> usize {
    0
}

#[cfg(test)]
pub(crate) fn capacity() -> usize {
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    const SIZE: usize = 49152;

    fn heap() -> &'static Heap {
        let heap = Box::leak(Box::new(Heap::new()));
        let layout = Layout::from_size_align(Heap::footprint(SIZE), ALIGN).unwrap();
        // SAFETY: The leaked block is aligned, large enough and never used elsewhere.
        unsafe { heap.init(std::alloc::alloc(layout), SIZE) };
        heap
    }

    fn trees_empty(heap: &Heap) -> bool {
        heap.region
            .lock()
            .as_ref()
            .unwrap()
            .trees
            .iter()
            .all(|&n| n == 0)
    }

    #[test]
    fn fit_picks_the_largest_valid_size_within_the_footprint() {
        assert_eq!(Heap::fit(Heap::footprint(SIZE)), Some(SIZE));
        assert_eq!(Heap::fit(Heap::footprint(SIZE) - 1), Some(32768 + 8192));
        let mib = 1024 * 1024;
        assert_eq!(Heap::fit(150 * mib), Some(136 * mib));
        assert_eq!(Heap::fit(22 * mib), Some(20 * mib));
        assert_eq!(Heap::fit(Heap::footprint(96 * mib)), Some(96 * mib));
        assert_eq!(Heap::fit(4096), None);
    }

    #[test]
    fn split_leaves_an_eighth_of_free_memory_to_the_network_heap() {
        let kib = 1024;
        let mib = 1024 * kib;
        // QEMU's memory map at 128 MiB under SeaBIOS, then under OVMF.
        assert_eq!(split(&[128448 * kib], 8 * mib), Some((96 * mib, 20 * mib)));
        let ovmf = [5696, 12, 24, 4, 117608, 32].map(|length| length * kib);
        assert_eq!(split(&ovmf, 8 * mib), Some((96 * mib, 12 * mib)));
        // The relay heap shrinks to keep the network heap at its minimum.
        assert_eq!(split(&ovmf, 16 * mib), Some((80 * mib, 24 * mib)));
        assert_eq!(split(&[], 8 * mib), None);
    }

    #[test]
    fn split_counts_the_page_that_ends_the_relay_heap() {
        // The kernel carves the relay heap's footprint rounded up to a page.
        for pages in 16..2048 {
            let length = pages * ALIGN;
            if let Some((relay, network)) = split(&[length], ALIGN) {
                let used = Heap::footprint(relay).next_multiple_of(ALIGN);
                assert!(used + Heap::footprint(network) <= length, "{length}");
            }
        }
    }

    #[test]
    fn used_bytes_follow_allocation_and_release() {
        let heap = heap();
        let used = || heap.used();
        let small = Layout::from_size_align(27, 16).unwrap();
        let large = Layout::from_size_align(5000, 8).unwrap();
        // SAFETY: Both layouts are nonempty, and each allocation is freed once.
        unsafe {
            let a = heap.alloc(small);
            assert_eq!(used(), MIN_BLOCK);
            let b = heap.alloc(large);
            assert_eq!(used(), MIN_BLOCK + 8192);
            heap.dealloc(a, small);
            assert_eq!(used(), 8192);
            heap.dealloc(b, large);
        }
        assert_eq!(used(), 0);
    }

    #[test]
    fn allocation_fails_before_init() {
        let heap = Heap::new();
        // SAFETY: The layout is nonempty.
        assert!(unsafe { heap.alloc(Layout::new::<u64>()) }.is_null());
    }

    #[test]
    fn mixed_alignments_fit_through_repeated_allocation_and_release() {
        let heap = heap();
        let base = heap.region.lock().as_ref().unwrap().arena.addr();
        let mut live: Vec<(*mut u8, Layout)> = Vec::new();
        let mut seq = 7_u32;
        for _ in 0..4000 {
            seq = seq.wrapping_mul(1664525).wrapping_add(1013904223);
            if !live.is_empty() && seq.is_multiple_of(3) {
                let (p, layout) = live.swap_remove(seq as usize % live.len());
                // SAFETY: The pointer and layout came from this heap.
                unsafe { heap.dealloc(p, layout) };
                continue;
            }
            let layout =
                Layout::from_size_align(1 + (seq >> 8) as usize % 4096, 1 << (seq % 15)).unwrap();
            // SAFETY: The layout is nonempty. Each live entry owns one allocation.
            let p = unsafe { heap.alloc(layout) };
            if p.is_null() {
                continue;
            }
            let start = p.addr();
            let end = start + layout.size();
            assert!(start.is_multiple_of(layout.align()));
            assert!(start >= base && end <= base + 49152);
            assert!(start >= base + 32768 || end <= base + 32768);
            assert!(
                live.iter()
                    .all(|(q, l)| end <= q.addr() || start >= q.addr() + l.size())
            );
            live.push((p, layout));
        }
        for (p, layout) in live {
            // SAFETY: Each remaining allocation is returned exactly once.
            unsafe { heap.dealloc(p, layout) };
        }
        assert!(trees_empty(heap));
    }

    #[test]
    fn allocations_stay_disjoint_and_reuse_coalesced_space() {
        let heap = heap();
        let small = Layout::from_size_align(27, 16).unwrap();
        let mut blocks = Vec::new();
        // SAFETY: Each successful allocation is used within its layout and freed once.
        unsafe {
            for n in 0..49152 / MIN_BLOCK {
                let p = heap.alloc(small);
                assert!(!p.is_null() && p.addr().is_multiple_of(16));
                p.write_bytes(n as u8, small.size());
                blocks.push(p);
            }
            assert!(heap.alloc(small).is_null());
            assert!(!heap.has_free_block(MIN_BLOCK));
            for i in (0..blocks.len())
                .step_by(2)
                .chain((1..blocks.len()).step_by(2))
            {
                assert_eq!(*blocks[i].add(small.size() - 1), i as u8);
                heap.dealloc(blocks[i], small);
            }
            let first = Layout::from_size_align(32768, ALIGN).unwrap();
            let second = Layout::from_size_align(4097, 8192).unwrap();
            let a = heap.alloc(first);
            assert!(!heap.has_free_block(32768));
            assert!(heap.has_free_block(16384));
            let b = heap.alloc(second);
            assert!(!a.is_null() && a.addr().is_multiple_of(ALIGN));
            assert!(!b.is_null() && b.addr().is_multiple_of(8192));
            assert!(heap.alloc(small).is_null());
            heap.dealloc(b, second);
            heap.dealloc(a, first);
            assert!(heap.has_free_block(32768));
        }
        assert!(trees_empty(heap));
    }
}

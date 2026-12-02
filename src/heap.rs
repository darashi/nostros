use core::alloc::{GlobalAlloc, Layout};
use core::{ptr, slice};

use crate::sync::Mutex;

const ALIGN: usize = 4096;
const MIN_BLOCK: usize = 32;
#[cfg(not(test))]
const HEAP_SIZE: usize = 96 * 1024 * 1024;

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

// The arena and, right after it, its trees: memory handed over once at boot.
struct Region {
    arena: *mut u8,
    trees: &'static mut [u8],
    // Bytes in allocated blocks, including rounding to a power of two.
    used: usize,
}

// SAFETY: The region is owned by the heap, and its mutex serializes all access.
unsafe impl Send for Region {}

// Allocations fail until init hands the heap its memory.
struct Heap<const N: usize> {
    region: Mutex<Option<Region>>,
}

impl<const N: usize> Heap<N> {
    const FIRST: usize = N.next_power_of_two() / 2;
    const TREE: usize = 2 * N / MIN_BLOCK;
    const BYTES: usize = N + Self::TREE;

    const fn new() -> Self {
        assert!(Self::FIRST.is_multiple_of(ALIGN));
        assert!((N - Self::FIRST).is_power_of_two() && N - Self::FIRST >= MIN_BLOCK);
        Self {
            region: Mutex::new(None),
        }
    }

    /// # Safety
    /// `memory` must be ALIGN-aligned, valid for `BYTES` bytes and owned by the heap forever.
    unsafe fn init(&self, memory: *mut u8) {
        // SAFETY: The caller hands over `BYTES` bytes, and the trees follow the arena.
        let trees = unsafe { slice::from_raw_parts_mut(memory.add(N), Self::TREE) };
        trees.fill(0);
        *self.region.lock() = Some(Region {
            arena: memory,
            trees,
            used: 0,
        });
    }

    /// Checks the two buddy-tree roots without allocating or walking the arena.
    fn has_free_block(&self, bytes: usize) -> bool {
        debug_assert!(bytes >= MIN_BLOCK && bytes.is_power_of_two());
        let guard = self.region.lock();
        let Some(region) = guard.as_ref() else {
            return false;
        };
        let (first, second) = region.trees.split_at(2 * Self::FIRST / MIN_BLOCK);
        let wanted = (bytes / MIN_BLOCK).ilog2() as u8 + 1;
        [first, second]
            .iter()
            .any(|tree| available(tree[1], tree.len().ilog2() as u8) >= wanted)
    }
}

// SAFETY: alloc rounds each layout to a sufficiently large, aligned block.
// Both operations hold the same lock and never allocate recursively.
unsafe impl<const N: usize> GlobalAlloc for Heap<N> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let Some(block) = block_size(layout) else {
            return ptr::null_mut();
        };
        let mut region = self.region.lock();
        let Some(Region { arena, trees, used }) = region.as_mut() else {
            return ptr::null_mut();
        };
        let (first, second) = trees.split_at_mut(2 * Self::FIRST / MIN_BLOCK);
        let Some(offset) =
            take(first, block).or_else(|| take(second, block).map(|n| Self::FIRST + n))
        else {
            return ptr::null_mut();
        };
        *used += block;
        let base = arena.wrapping_add(offset);
        base.wrapping_add(base.align_offset(layout.align()))
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        let block = block_size(layout).unwrap();
        let mut region = self.region.lock();
        let Region { arena, trees, used } = region.as_mut().unwrap();
        *used -= block;
        let offset = ptr.addr() - arena.addr();
        let (first, second) = trees.split_at_mut(2 * Self::FIRST / MIN_BLOCK);
        if offset < Self::FIRST {
            release(first, block, offset);
        } else {
            release(second, block, offset - Self::FIRST);
        }
    }
}

#[cfg(not(test))]
#[global_allocator]
static HEAP: Heap<HEAP_SIZE> = Heap::new();

// A static arena would stretch the kernel image past 8 MiB, and UEFI firmware such as OVMF
// keeps memory there, so Limine refuses to load the kernel. Take the arena from the free
// memory instead, in a Unikraft constructor, which runs before ukboot hands the rest of the
// free memory to its own allocator.
#[cfg(not(test))]
unsafe extern "C" {
    fn ukplat_memregion_alloc(size: usize, kind: core::ffi::c_int, flags: u16) -> *mut u8;
}

#[cfg(not(test))]
extern "C" fn reserve() {
    const UKPLAT_MEMRT_RESERVED: core::ffi::c_int = 0x2;
    const UKPLAT_MEMRF_READ_WRITE: u16 = 0x3;
    // SAFETY: Constructors run once, on the boot CPU, while the memory regions are still free.
    let memory = unsafe {
        ukplat_memregion_alloc(
            Heap::<HEAP_SIZE>::BYTES,
            UKPLAT_MEMRT_RESERVED,
            UKPLAT_MEMRF_READ_WRITE,
        )
    };
    if !memory.is_null() {
        // SAFETY: The region is page-aligned and taken out of the free memory for good.
        unsafe { HEAP.init(memory) };
    }
}

#[cfg(not(test))]
#[used]
#[unsafe(link_section = ".uk_ctortab0")]
static RESERVE: extern "C" fn() = reserve;

/// Whether the constructor found room for the heap.
#[cfg(not(test))]
pub(crate) fn reserved() -> bool {
    HEAP.region.lock().is_some()
}

/// Leave working space for parsing a maximum-size message, serializing its replies,
/// and releasing sessions. A contiguous block also accounts for heap fragmentation.
/// A 256 KiB REQ of one-letter tag values parses into 64 Ki strings, about 5 MiB with
/// their vector's growth.
#[cfg(not(test))]
pub(crate) fn under_pressure() -> bool {
    !HEAP.has_free_block(8 * 1024 * 1024)
}

/// Bytes in allocated blocks of the relay heap.
#[cfg(not(test))]
pub(crate) fn used() -> usize {
    HEAP.region.lock().as_ref().map_or(0, |region| region.used)
}

#[cfg(not(test))]
pub(crate) const CAPACITY: usize = HEAP_SIZE;

#[cfg(test)]
pub(crate) fn under_pressure() -> bool {
    false // Unit tests use the host allocator.
}

#[cfg(test)]
pub(crate) fn used() -> usize {
    0
}

#[cfg(test)]
pub(crate) const CAPACITY: usize = 0;

#[cfg(test)]
mod tests {
    use super::*;

    fn heap() -> &'static Heap<49152> {
        let heap = Box::leak(Box::new(Heap::new()));
        let layout = Layout::from_size_align(Heap::<49152>::BYTES, ALIGN).unwrap();
        // SAFETY: The leaked block is aligned, large enough and never used elsewhere.
        unsafe { heap.init(std::alloc::alloc(layout)) };
        heap
    }

    fn trees_empty(heap: &Heap<49152>) -> bool {
        heap.region
            .lock()
            .as_ref()
            .unwrap()
            .trees
            .iter()
            .all(|&n| n == 0)
    }

    #[test]
    fn used_bytes_follow_allocation_and_release() {
        let heap = heap();
        let used = || heap.region.lock().as_ref().unwrap().used;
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
        let heap = Heap::<49152>::new();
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

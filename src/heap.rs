use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::ptr;

use crate::sync::Mutex;

const ALIGN: usize = 4096;
const MIN_BLOCK: usize = 32;
#[cfg(not(test))]
const HEAP_SIZE: usize = 96 * 1024 * 1024;

// Each power-of-two region has a binary buddy tree, indexed from 1. A zero
// node is wholly free, a one is occupied, and larger values encode the
// largest free block below the node. Untouched trees live entirely in BSS.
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

#[repr(align(4096))]
struct Arena<const N: usize>(UnsafeCell<[u8; N]>);

struct Heap<const N: usize, const TREE: usize> {
    arena: Arena<N>,
    trees: Mutex<[u8; TREE]>,
}

// SAFETY: The trees grant exclusive ownership of disjoint blocks in the arena.
unsafe impl<const N: usize, const TREE: usize> Sync for Heap<N, TREE> {}

impl<const N: usize, const TREE: usize> Heap<N, TREE> {
    const FIRST: usize = N.next_power_of_two() / 2;

    const fn new() -> Self {
        assert!(Self::FIRST.is_multiple_of(ALIGN));
        assert!((N - Self::FIRST).is_power_of_two() && N - Self::FIRST >= MIN_BLOCK);
        assert!(TREE == 2 * N / MIN_BLOCK);
        Self {
            arena: Arena(UnsafeCell::new([0; N])),
            trees: Mutex::new([0; TREE]),
        }
    }
}

// SAFETY: alloc rounds each layout to a sufficiently large, aligned block.
// Both operations hold the same tree lock and never allocate recursively.
unsafe impl<const N: usize, const TREE: usize> GlobalAlloc for Heap<N, TREE> {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let Some(block) = block_size(layout) else {
            return ptr::null_mut();
        };
        let mut trees = self.trees.lock();
        let (first, second) = trees.split_at_mut(2 * Self::FIRST / MIN_BLOCK);
        let Some(offset) =
            take(first, block).or_else(|| take(second, block).map(|n| Self::FIRST + n))
        else {
            return ptr::null_mut();
        };
        let base = self.arena.0.get().cast::<u8>().wrapping_add(offset);
        base.wrapping_add(base.align_offset(layout.align()))
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        let offset = ptr.addr() - self.arena.0.get().addr();
        let block = block_size(layout).unwrap();
        let mut trees = self.trees.lock();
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
static HEAP: Heap<HEAP_SIZE, { 2 * HEAP_SIZE / MIN_BLOCK }> = Heap::new();

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mixed_alignments_fit_through_repeated_allocation_and_release() {
        static HEAP: Heap<49152, 3072> = Heap::new();
        let base = HEAP.arena.0.get().addr();
        let mut live: Vec<(*mut u8, Layout)> = Vec::new();
        let mut seq = 7_u32;
        for _ in 0..4000 {
            seq = seq.wrapping_mul(1664525).wrapping_add(1013904223);
            if !live.is_empty() && seq.is_multiple_of(3) {
                let (p, layout) = live.swap_remove(seq as usize % live.len());
                // SAFETY: The pointer and layout came from this heap.
                unsafe { HEAP.dealloc(p, layout) };
                continue;
            }
            let layout =
                Layout::from_size_align(1 + (seq >> 8) as usize % 4096, 1 << (seq % 15)).unwrap();
            // SAFETY: The layout is nonempty. Each live entry owns one allocation.
            let p = unsafe { HEAP.alloc(layout) };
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
            unsafe { HEAP.dealloc(p, layout) };
        }
        assert!(HEAP.trees.lock().iter().all(|&n| n == 0));
    }

    #[test]
    fn allocations_stay_disjoint_and_reuse_coalesced_space() {
        static HEAP: Heap<49152, 3072> = Heap::new();
        let small = Layout::from_size_align(27, 16).unwrap();
        let mut blocks = Vec::new();
        // SAFETY: Each successful allocation is used within its layout and freed once.
        unsafe {
            for n in 0..49152 / MIN_BLOCK {
                let p = HEAP.alloc(small);
                assert!(!p.is_null() && p.addr().is_multiple_of(16));
                p.write_bytes(n as u8, small.size());
                blocks.push(p);
            }
            assert!(HEAP.alloc(small).is_null());
            for i in (0..blocks.len())
                .step_by(2)
                .chain((1..blocks.len()).step_by(2))
            {
                assert_eq!(*blocks[i].add(small.size() - 1), i as u8);
                HEAP.dealloc(blocks[i], small);
            }
            let first = Layout::from_size_align(32768, ALIGN).unwrap();
            let second = Layout::from_size_align(4097, 8192).unwrap();
            let a = HEAP.alloc(first);
            let b = HEAP.alloc(second);
            assert!(!a.is_null() && a.addr().is_multiple_of(ALIGN));
            assert!(!b.is_null() && b.addr().is_multiple_of(8192));
            assert!(HEAP.alloc(small).is_null());
            HEAP.dealloc(b, second);
            HEAP.dealloc(a, first);
        }
        assert!(HEAP.trees.lock().iter().all(|&n| n == 0));
    }
}

//! The legacy virtio-net PCI device: one receive and one transmit virtqueue over port I/O.
//!
//! Each queue owns a buffer per descriptor, so descriptor `n` always points at buffer `n`.
//! The receive queue keeps every buffer posted to the device. The transmit queue keeps a stack
//! of the descriptors that the device has handed back.

use core::alloc::{GlobalAlloc, Layout};
use core::ptr::{self, addr_of_mut};
use core::sync::atomic::{Ordering, fence};

use super::cpu::{inb, inl, inw, outb, outl, outw};
use crate::heap::NETWORK;

const VENDOR: u16 = 0x1af4;
const TRANSITIONAL_NET: u16 = 0x1000;

// Legacy register offsets from BAR0.
const HOST_FEATURES: u16 = 0x00;
const GUEST_FEATURES: u16 = 0x04;
const QUEUE_PFN: u16 = 0x08;
const QUEUE_SIZE: u16 = 0x0c;
const QUEUE_SELECT: u16 = 0x0e;
const QUEUE_NOTIFY: u16 = 0x10;
const STATUS: u16 = 0x12;
pub(super) const ISR: u16 = 0x13;
const MAC: u16 = 0x14;

const STATUS_ACKNOWLEDGE: u8 = 1;
const STATUS_DRIVER: u8 = 2;
const STATUS_DRIVER_OK: u8 = 4;
const FEATURE_MAC: u32 = 1 << 5;
// The header and the frame may share one descriptor.
const FEATURE_ANY_LAYOUT: u32 = 1 << 27;

const DESC_WRITE: u16 = 2;
const AVAIL_NO_INTERRUPT: u16 = 1;
const USED_NO_NOTIFY: u16 = 1;

/// The virtio-net header without merged receive buffers.
const HEADER: usize = 10;
const BUFFER: usize = 2048;
pub(crate) const MAX_FRAME: usize = BUFFER - HEADER;

const RX: u16 = 0;
const TX: u16 = 1;

fn pci_read(bus: u8, device: u8, function: u8, offset: u8) -> u32 {
    let address = 1 << 31
        | u32::from(bus) << 16
        | u32::from(device) << 11
        | u32::from(function) << 8
        | u32::from(offset & 0xfc);
    outl(0xcf8, address);
    inl(0xcfc)
}

fn pci_write(bus: u8, device: u8, function: u8, offset: u8, value: u32) {
    let address = 1 << 31
        | u32::from(bus) << 16
        | u32::from(device) << 11
        | u32::from(function) << 8
        | u32::from(offset & 0xfc);
    outl(0xcf8, address);
    outl(0xcfc, value);
}

#[repr(C)]
struct Desc {
    addr: u64,
    len: u32,
    flags: u16,
    next: u16,
}

#[repr(C)]
struct UsedElem {
    id: u32,
    len: u32,
}

/// A legacy split virtqueue: descriptors, then the available ring, then, on the next page,
/// the used ring.
struct Queue {
    size: u16,
    desc: *mut Desc,
    avail: *mut u16,
    used: *mut u16,
    buffers: *mut u8,
    // Used ring entries consumed so far.
    seen: u16,
}

impl Queue {
    fn new(io: u16, index: u16) -> Option<Self> {
        outw(io + QUEUE_SELECT, index);
        let size = inw(io + QUEUE_SIZE);
        if size == 0 {
            return None;
        }
        let n = usize::from(size);
        let used_at = (16 * n + 2 * (3 + n)).next_multiple_of(4096);
        let ring_bytes = used_at + (6 + 8 * n).next_multiple_of(4096);
        let ring = zeroed(ring_bytes, 4096)?;
        let buffers = zeroed(n * BUFFER, 4096)?;
        let queue = Self {
            size,
            desc: ring.cast(),
            // SAFETY: Both rings lie inside the allocation.
            avail: unsafe { ring.add(16 * n) }.cast(),
            used: unsafe { ring.add(used_at) }.cast(),
            buffers,
            seen: 0,
        };
        for id in 0..size {
            // SAFETY: Each descriptor lies inside the ring, and memory is identity-mapped.
            unsafe {
                queue.desc.add(usize::from(id)).write(Desc {
                    addr: queue.buffer(id) as u64,
                    len: BUFFER as u32,
                    flags: 0,
                    next: 0,
                });
            }
        }
        outl(io + QUEUE_PFN, (ring as usize >> 12) as u32);
        Some(queue)
    }

    fn buffer(&self, id: u16) -> *mut u8 {
        // SAFETY: Each descriptor has a BUFFER-byte slot in the allocation.
        unsafe { self.buffers.add(usize::from(id) * BUFFER) }
    }

    fn used_flags(&self) -> u16 {
        // SAFETY: The device writes the used ring, so read it volatile.
        unsafe { self.used.read_volatile() }
    }

    fn used_idx(&self) -> u16 {
        // SAFETY: As for used_flags.
        unsafe { self.used.add(1).read_volatile() }
    }

    /// The next used descriptor and its length, if the device has handed one back.
    fn next_used(&mut self) -> Option<(u16, usize)> {
        if self.used_idx() == self.seen {
            return None;
        }
        fence(Ordering::Acquire);
        let slot = usize::from(self.seen % self.size);
        // SAFETY: The used ring holds `size` elements after its flags and index.
        let elem = unsafe {
            self.used
                .add(2)
                .cast::<UsedElem>()
                .add(slot)
                .read_volatile()
        };
        self.seen = self.seen.wrapping_add(1);
        Some((elem.id as u16, elem.len as usize))
    }

    /// Offers descriptor `id` to the device.
    fn offer(&mut self, io: u16, queue: u16, id: u16) {
        // SAFETY: The available ring holds flags, an index and `size` entries.
        unsafe {
            let idx = self.avail.add(1).read_volatile();
            self.avail
                .add(2 + usize::from(idx % self.size))
                .write_volatile(id);
            fence(Ordering::Release);
            self.avail.add(1).write_volatile(idx.wrapping_add(1));
        }
        fence(Ordering::SeqCst);
        if self.used_flags() & USED_NO_NOTIFY == 0 {
            outw(io + QUEUE_NOTIFY, queue);
        }
    }
}

fn zeroed(bytes: usize, align: usize) -> Option<*mut u8> {
    let layout = Layout::from_size_align(bytes, align).ok()?;
    // SAFETY: The layout is nonempty. The network heap keeps the memory for good.
    let memory = unsafe { NETWORK.alloc(layout) };
    if memory.is_null() {
        return None;
    }
    // SAFETY: The allocation is `bytes` long.
    unsafe { memory.write_bytes(0, bytes) };
    Some(memory)
}

pub(super) struct Nic {
    io: u16,
    rx: Queue,
    tx: Queue,
    // Transmit descriptors that the device has returned.
    free: *mut u16,
    free_count: u16,
    // The receive descriptor that the caller is reading, if any.
    held: Option<u16>,
}

// SAFETY: The device's memory belongs to the Nic, and its mutex serializes access.
unsafe impl Send for Nic {}

pub(super) struct Found {
    pub nic: Nic,
    pub mac: [u8; 6],
    // None when firmware assigned no legacy IRQ. The wait loop then polls every timer tick.
    pub irq: Option<u8>,
}

/// Finds the first transitional virtio-net device and brings it up.
pub(super) fn probe() -> Result<Found, &'static str> {
    let (bus, device) = (0..=255u8)
        .flat_map(|bus| (0..32u8).map(move |device| (bus, device)))
        .find(|&(bus, device)| {
            let id = pci_read(bus, device, 0, 0);
            id as u16 == VENDOR && (id >> 16) as u16 == TRANSITIONAL_NET
        })
        .ok_or("no legacy virtio-net PCI device")?;
    let bar0 = pci_read(bus, device, 0, 0x10);
    if bar0 & 1 == 0 {
        return Err("virtio-net BAR0 is not an I/O port range");
    }
    let io = (bar0 & !3) as u16;
    let irq = Some(pci_read(bus, device, 0, 0x3c) as u8).filter(|&irq| irq < 16);
    // Enable I/O decoding and bus mastering, and clear the INTx disable bit.
    let command = pci_read(bus, device, 0, 0x04);
    pci_write(
        bus,
        device,
        0,
        0x04,
        (command & 0xffff & !(1 << 10)) | 0b101,
    );

    outb(io + STATUS, 0);
    outb(io + STATUS, STATUS_ACKNOWLEDGE);
    outb(io + STATUS, STATUS_ACKNOWLEDGE | STATUS_DRIVER);
    let features = inl(io + HOST_FEATURES);
    if features & FEATURE_MAC == 0 {
        return Err("virtio-net offers no MAC address");
    }
    outl(
        io + GUEST_FEATURES,
        features & (FEATURE_MAC | FEATURE_ANY_LAYOUT),
    );
    let mut rx = Queue::new(io, RX).ok_or("cannot set up the receive queue")?;
    let tx = Queue::new(io, TX).ok_or("cannot set up the transmit queue")?;
    let free: *mut u16 = zeroed(2 * usize::from(tx.size), 2)
        .ok_or("cannot set up the transmit queue")?
        .cast();
    for id in 0..tx.size {
        // SAFETY: The stack holds one entry per transmit descriptor.
        unsafe { free.add(usize::from(id)).write(id) };
    }
    // SAFETY: The flags word is the first field of the available ring. Receive interrupts stay
    // off until the relay waits for input.
    unsafe {
        tx.avail.write_volatile(AVAIL_NO_INTERRUPT);
        rx.avail.write_volatile(AVAIL_NO_INTERRUPT);
    }
    let mac = [0u16, 1, 2, 3, 4, 5].map(|n| inb(io + MAC + n));
    outb(
        io + STATUS,
        STATUS_ACKNOWLEDGE | STATUS_DRIVER | STATUS_DRIVER_OK,
    );
    for id in 0..rx.size {
        // SAFETY: Receive descriptors let the device write the whole buffer.
        unsafe { addr_of_mut!((*rx.desc.add(usize::from(id))).flags).write(DESC_WRITE) };
        rx.offer(io, RX, id);
    }
    let free_count = tx.size;
    Ok(Found {
        nic: Nic {
            io,
            rx,
            tx,
            free,
            free_count,
            held: None,
        },
        mac,
        irq,
    })
}

impl Nic {
    pub(super) fn io(&self) -> u16 {
        self.io
    }

    /// Turns receive interrupts on or off. The device may still interrupt shortly after `false`.
    pub(super) fn receive_interrupts(&self, on: bool) {
        // SAFETY: As in probe.
        unsafe {
            self.rx
                .avail
                .write_volatile(if on { 0 } else { AVAIL_NO_INTERRUPT })
        };
        // A frame used before the device sees the flag is caught by has_input.
        fence(Ordering::SeqCst);
    }

    pub(super) fn has_input(&self) -> bool {
        self.rx.used_idx() != self.rx.seen
    }

    /// The next received Ethernet frame. It stays valid until `release`.
    pub(super) fn receive(&mut self) -> Option<&[u8]> {
        debug_assert!(self.held.is_none());
        loop {
            let (id, len) = self.rx.next_used()?;
            if !(HEADER..=BUFFER).contains(&len) {
                self.rx.offer(self.io, RX, id);
                continue;
            }
            self.held = Some(id);
            // SAFETY: The device wrote `len` bytes, header first, into the buffer.
            return Some(unsafe {
                core::slice::from_raw_parts(self.rx.buffer(id).add(HEADER), len - HEADER)
            });
        }
    }

    /// Returns the frame from `receive` to the device.
    pub(super) fn release(&mut self) {
        if let Some(id) = self.held.take() {
            self.rx.offer(self.io, RX, id);
        }
    }

    /// Queues one frame of at most MAX_FRAME bytes, waiting for a free buffer if needed.
    pub(super) fn transmit(&mut self, frame: &[u8]) {
        debug_assert!(frame.len() <= MAX_FRAME);
        loop {
            while let Some((id, _)) = self.tx.next_used() {
                // SAFETY: At most `size` descriptors are ever outstanding.
                unsafe { self.free.add(usize::from(self.free_count)).write(id) };
                self.free_count += 1;
            }
            if self.free_count > 0 {
                break;
            }
            core::hint::spin_loop();
        }
        self.free_count -= 1;
        // SAFETY: The stack's top entry is a descriptor the device does not hold.
        let id = unsafe { self.free.add(usize::from(self.free_count)).read() };
        let buffer = self.tx.buffer(id);
        // SAFETY: The buffer holds the zeroed header and up to MAX_FRAME bytes after it.
        unsafe {
            buffer.write_bytes(0, HEADER);
            ptr::copy_nonoverlapping(frame.as_ptr(), buffer.add(HEADER), frame.len());
            let desc = self.tx.desc.add(usize::from(id));
            addr_of_mut!((*desc).len).write((HEADER + frame.len()) as u32);
        }
        self.tx.offer(self.io, TX, id);
    }
}

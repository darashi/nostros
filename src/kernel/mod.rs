//! A single-CPU x86_64 kernel for the relay: Multiboot boot, identity-mapped memory, the serial
//! console mirrored on the screen, PIC and PIT interrupts, the CMOS clock and one legacy
//! virtio-net device.

mod boot;
mod cpu;
mod screen;
mod virtio;

use core::fmt::{self, Write};
use core::sync::atomic::{AtomicI64, Ordering};
use core::{ptr, slice};

use crate::heap::{self, Heap, NETWORK, RELAY};
use crate::sync::Mutex;

pub(crate) struct Console;

impl Write for Console {
    fn write_str(&mut self, message: &str) -> fmt::Result {
        cpu::serial_write(message.as_bytes());
        screen::write(message.as_bytes());
        Ok(())
    }
}

fn print_banner() {
    for line in [
        r"    _   ______  _______________  ____  _____",
        r"   / | / / __ \/ ___/_  __/ __ \/ __ \/ ___/",
        r"  /  |/ / / / /\__ \ / / / /_/ / / / /\__ \",
        r" / /|  / /_/ /___/ // / / _, _/ /_/ /___/ /",
        r"/_/ |_/\____//____//_/ /_/ |_|\____//____/",
        "",
    ] {
        let _ = writeln!(Console, "{line}\r");
    }
}

/// Powers QEMU off through its fixed ACPI PM1a control port, or halts elsewhere.
pub(crate) fn crash() -> ! {
    cpu::outw(0x604, 0x2000);
    cpu::halt()
}

pub(crate) fn monotonic_ns() -> u64 {
    cpu::monotonic_ns()
}

// The wall time minus the uptime, and the uptime in seconds when the CMOS clock last set it.
static WALL_OFFSET: AtomicI64 = AtomicI64::new(0);
static WALL_CHECKED: AtomicI64 = AtomicI64::new(-1);

/// Seconds since the Unix epoch. The monotonic clock can run slightly fast or slow, by the error
/// in measuring the TSC or the hypervisor's own drift, so the CMOS clock is read again each
/// second of uptime. Both clocks drop fractions, so differences of a second are left alone.
pub(crate) fn unix_seconds() -> i64 {
    let uptime = (monotonic_ns() / 1_000_000_000) as i64;
    let mut offset = WALL_OFFSET.load(Ordering::Relaxed);
    if WALL_CHECKED.swap(uptime, Ordering::Relaxed) != uptime {
        let wall = cpu::rtc_unix_seconds();
        if (wall - offset - uptime).abs() > 1 {
            offset = wall - uptime;
            WALL_OFFSET.store(offset, Ordering::Relaxed);
        }
    }
    offset + uptime
}

static NIC: Mutex<Option<virtio::Nic>> = Mutex::new(None);

/// Halts until a frame arrives or the clock reaches `deadline_ns`.
pub(crate) fn wait_until(deadline_ns: u64) {
    // Receive interrupts only matter while halted. Left on, each frame would cost an exit to
    // the hypervisor for the interrupt and another for reading the ISR status.
    let interrupts = |on| {
        if let Some(nic) = NIC.lock().as_ref() {
            nic.receive_interrupts(on);
        }
    };
    interrupts(true);
    cpu::wait_until(deadline_ns, || {
        NIC.lock().as_ref().is_some_and(virtio::Nic::has_input)
    });
    interrupts(false);
}

/// lwIP's millisecond clock.
#[unsafe(no_mangle)]
extern "C" fn sys_now() -> u32 {
    (monotonic_ns() / 1_000_000) as u32
}

/// Borrows the next received frame until nic_release, or returns null.
#[unsafe(no_mangle)]
extern "C" fn nic_receive(len: &mut usize) -> *const u8 {
    let mut nic = NIC.lock();
    match nic.as_mut().and_then(virtio::Nic::receive) {
        Some(frame) => {
            *len = frame.len();
            frame.as_ptr()
        }
        None => ptr::null(),
    }
}

#[unsafe(no_mangle)]
extern "C" fn nic_release() {
    if let Some(nic) = NIC.lock().as_mut() {
        nic.release();
    }
}

/// # Safety
/// `frame` must be readable for `len` bytes.
#[unsafe(no_mangle)]
unsafe extern "C" fn nic_transmit(frame: *const u8, len: usize) -> bool {
    if len > virtio::MAX_FRAME {
        return false;
    }
    // SAFETY: The caller provides `len` readable bytes.
    let frame = unsafe { slice::from_raw_parts(frame, len) };
    NIC.lock().as_mut().map(|nic| nic.transmit(frame)).is_some()
}

#[unsafe(no_mangle)]
extern "C" fn nostros_lwip_assert(message: *const u8, file: *const u8, line: u32) -> ! {
    // SAFETY: lwIP passes NUL-terminated string literals.
    let [message, file] =
        [message, file].map(|text| unsafe { core::ffi::CStr::from_ptr(text.cast()) }.to_bytes());
    let _ = writeln!(
        Console,
        "lwIP assertion failed at {}:{line}: {}\r",
        file.escape_ascii(),
        message.escape_ascii()
    );
    crash()
}

// The Multiboot information fields this kernel reads.
#[repr(C)]
struct MultibootInfo {
    flags: u32,
    _memory_and_boot_device: [u32; 3],
    cmdline: u32,
    _modules_and_symbols: [u32; 6],
    mmap_length: u32,
    mmap_addr: u32,
    _drives_to_vbe: [u32; 9],
    framebuffer: screen::Framebuffer,
}

const _: () = assert!(core::mem::offset_of!(MultibootInfo, framebuffer) == 88);

const CMDLINE_MAX: usize = 4096;
const MIN_RELAY_HEAP: usize = 64 * 1024 * 1024;
const MIN_NETWORK_HEAP: usize = 8 * 1024 * 1024;
const MAX_RANGES: usize = 32;

/// Free physical memory below 4 GiB, outside the kernel image and the first megabyte.
struct FreeMemory {
    ranges: [(usize, usize); MAX_RANGES],
    count: usize,
}

impl FreeMemory {
    fn add(&mut self, start: usize, end: usize) {
        let start = start.next_multiple_of(4096);
        let end = end & !4095;
        if start < end && self.count < MAX_RANGES {
            self.ranges[self.count] = (start, end);
            self.count += 1;
        }
    }

    /// Carves `bytes` from the start of the largest range that holds them.
    fn take(&mut self, bytes: usize) -> Option<*mut u8> {
        let range = self.ranges[..self.count]
            .iter_mut()
            .filter(|(start, end)| end - start >= bytes)
            .max_by_key(|(start, end)| end - start)?;
        let start = range.0;
        range.0 += bytes.next_multiple_of(4096);
        Some(start as *mut u8)
    }

    fn lengths(&self) -> [usize; MAX_RANGES] {
        self.ranges.map(|(start, end)| end - start)
    }
}

unsafe extern "C" {
    static __kernel_start: u8;
    static __kernel_end: u8;
}

/// Copies the command line, sets up the screen and collects free memory before anything can
/// overwrite the Multiboot information, which the loader may have placed in free memory.
///
/// # Safety
/// `info` must point at the loader's Multiboot information.
unsafe fn read_multiboot(info: *const MultibootInfo, cmdline: &mut [u8]) -> (usize, FreeMemory) {
    // SAFETY: The caller passes the loader's structure.
    let info = unsafe { &*info };
    let mut len = 0;
    if info.flags & (1 << 2) != 0 {
        // SAFETY: The loader provides a NUL-terminated command line.
        let text = unsafe { core::ffi::CStr::from_ptr(info.cmdline as usize as *const _) };
        len = text.count_bytes().min(cmdline.len());
        cmdline[..len].copy_from_slice(&text.to_bytes()[..len]);
    }
    if info.flags & (1 << 12) != 0 {
        screen::init(&info.framebuffer);
    }
    let mut free = FreeMemory {
        ranges: [(0, 0); MAX_RANGES],
        count: 0,
    };
    if info.flags & (1 << 6) == 0 {
        return (len, free);
    }
    let kernel = (&raw const __kernel_start).addr()..(&raw const __kernel_end).addr();
    let mut entry = info.mmap_addr as usize;
    let end = entry + info.mmap_length as usize;
    while entry < end {
        // SAFETY: Each entry has a size field followed by a 64-bit base, length and type.
        let (size, base, length, kind) = unsafe {
            let p = entry as *const u8;
            (
                p.cast::<u32>().read_unaligned() as usize,
                p.add(4).cast::<u64>().read_unaligned(),
                p.add(12).cast::<u64>().read_unaligned(),
                p.add(20).cast::<u32>().read_unaligned(),
            )
        };
        entry += size + 4;
        if kind != 1 {
            continue;
        }
        let start = base.clamp(1 << 20, 1 << 32) as usize;
        let stop = base.saturating_add(length).min(1 << 32) as usize;
        free.add(start, stop.min(kernel.start));
        free.add(start.max(kernel.end), stop);
    }
    (len, free)
}

fn fail(message: &str) -> ! {
    let _ = writeln!(Console, "{message}\r");
    crash()
}

#[unsafe(no_mangle)]
extern "C" fn kernel_main(multiboot: u32) -> ! {
    cpu::serial_init();
    let mut cmdline = [0u8; CMDLINE_MAX];
    // SAFETY: The boot stub passes the address that the loader left in EBX.
    let (len, mut free) =
        unsafe { read_multiboot(multiboot as usize as *const MultibootInfo, &mut cmdline) };
    print_banner();

    // The relay heap is 96 MiB with 128 MiB of RAM and 192 MiB with 256 MiB.
    let (relay_size, network_size) = heap::split(&free.lengths()[..free.count], MIN_NETWORK_HEAP)
        .filter(|&(size, _)| size >= MIN_RELAY_HEAP)
        .unwrap_or_else(|| fail("Not enough memory for the relay heap"));
    let relay = free.take(Heap::footprint(relay_size)).unwrap();
    // SAFETY: The range is page-aligned, free and never handed out again.
    unsafe { RELAY.init(relay, relay_size) };
    let network = free.take(Heap::footprint(network_size)).unwrap();
    // SAFETY: As for the relay heap.
    unsafe { NETWORK.init(network, network_size) };

    let clock = cpu::clock_init();
    let _ = writeln!(Console, "Counting time with {clock}\r");
    cpu::interrupts_init();
    let found = virtio::probe().unwrap_or_else(|reason| fail(reason));
    let io = found.nic.io();
    *NIC.lock() = Some(found.nic);
    if let Some(irq) = found.irq {
        cpu::enable_device_irq(irq, io + virtio::ISR);
    }

    crate::server::main(&cmdline[..len], found.mac);
    crash()
}

//! Port I/O, the serial console, interrupts, the PIT, the monotonic clock and the CMOS
//! real-time clock.

use core::arch::asm;
use core::arch::x86_64::{__cpuid, _rdtsc};
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU16, AtomicU32, AtomicU64, Ordering};

pub(super) fn outb(port: u16, value: u8) {
    // SAFETY: Port writes have no memory effects visible to Rust.
    unsafe { asm!("out dx, al", in("dx") port, in("al") value, options(nomem, nostack)) };
}

pub(super) fn outw(port: u16, value: u16) {
    // SAFETY: As for outb.
    unsafe { asm!("out dx, ax", in("dx") port, in("ax") value, options(nomem, nostack)) };
}

pub(super) fn outl(port: u16, value: u32) {
    // SAFETY: As for outb.
    unsafe { asm!("out dx, eax", in("dx") port, in("eax") value, options(nomem, nostack)) };
}

pub(super) fn inb(port: u16) -> u8 {
    let value;
    // SAFETY: Port reads have no memory effects visible to Rust.
    unsafe { asm!("in al, dx", out("al") value, in("dx") port, options(nomem, nostack)) };
    value
}

pub(super) fn inw(port: u16) -> u16 {
    let value;
    // SAFETY: As for inb.
    unsafe { asm!("in ax, dx", out("ax") value, in("dx") port, options(nomem, nostack)) };
    value
}

pub(super) fn inl(port: u16) -> u32 {
    let value;
    // SAFETY: As for inb.
    unsafe { asm!("in eax, dx", out("eax") value, in("dx") port, options(nomem, nostack)) };
    value
}

const COM1: u16 = 0x3f8;

/// 115200 baud, 8 data bits, no parity, one stop bit, no interrupts.
pub(super) fn serial_init() {
    for (offset, value) in [
        (1, 0x00),
        (3, 0x80),
        (0, 0x01),
        (1, 0x00),
        (3, 0x03),
        (2, 0xc7),
    ] {
        outb(COM1 + offset, value);
    }
}

pub(super) fn serial_write(bytes: &[u8]) {
    for &byte in bytes {
        while inb(COM1 + 5) & 0x20 == 0 {
            core::hint::spin_loop();
        }
        outb(COM1, byte);
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Gate {
    offset_low: u16,
    selector: u16,
    ist: u8,
    attributes: u8,
    offset_mid: u16,
    offset_high: u32,
    reserved: u32,
}

impl Gate {
    const EMPTY: Self = Self::new(0);

    const fn new(handler: usize) -> Self {
        Self {
            offset_low: handler as u16,
            selector: 0x08,
            ist: 0,
            attributes: 0x8e, // present, ring 0, interrupt gate
            offset_mid: (handler >> 16) as u16,
            offset_high: (handler >> 32) as u32,
            reserved: 0,
        }
    }
}

static mut IDT: [Gate; 256] = [Gate::EMPTY; 256];

unsafe extern "C" {
    static vector_entries: [usize; 48];
    fn ignored_vector();
}

const PIC1: u16 = 0x20;
const PIC2: u16 = 0xa0;
const PIT_HZ: u64 = 1_193_182;
const PIT_DIVISOR: u16 = 1193;

// The network device's IRQ line and the port that acknowledges it, once configured.
static DEVICE_IRQ: AtomicU8 = AtomicU8::new(u8::MAX);
static DEVICE_ACK_PORT: AtomicU16 = AtomicU16::new(0);

/// Loads the IDT, remaps the PICs to vectors 32-47, starts the 1 kHz PIT that wakes the CPU and
/// enables interrupts. Only the timer and the cascade are unmasked.
pub(super) fn interrupts_init() {
    let idt = &raw mut IDT;
    for vector in 0..256 {
        // SAFETY: The table has 48 entry stubs.
        let handler = unsafe { vector_entries.get(vector).copied() }
            .unwrap_or(ignored_vector as *const () as usize);
        // SAFETY: Boot runs on one CPU with interrupts off, so nothing else touches the IDT.
        unsafe { idt.cast::<Gate>().add(vector).write(Gate::new(handler)) };
    }
    let base = idt as u64;
    let pointer: [u16; 5] = [
        (size_of::<[Gate; 256]>() - 1) as u16,
        base as u16,
        (base >> 16) as u16,
        (base >> 32) as u16,
        (base >> 48) as u16,
    ];
    // SAFETY: The descriptor names the IDT filled in above, which lives forever.
    unsafe { asm!("lidt [{}]", in(reg) &pointer, options(readonly, nostack)) };
    for (port, value) in [
        (PIC1, 0x11),
        (PIC2, 0x11),
        (PIC1 + 1, 32),
        (PIC2 + 1, 40),
        (PIC1 + 1, 4),
        (PIC2 + 1, 2),
        (PIC1 + 1, 1),
        (PIC2 + 1, 1),
        // Firmware may leave IRQ2 masked, which would block every IRQ from the second PIC.
        (PIC1 + 1, !0b101),
        (PIC2 + 1, 0xff),
    ] {
        outb(port, value);
    }
    outb(0x43, 0x34); // channel 0, low then high byte, rate generator
    outb(0x40, PIT_DIVISOR as u8);
    outb(0x40, (PIT_DIVISOR >> 8) as u8);
    // SAFETY: Every vector has a handler.
    unsafe { asm!("sti", options(nomem, nostack)) };
}

/// Routes `irq` to the network device. Its handler reads `ack_port`, which lowers the line.
pub(super) fn enable_device_irq(irq: u8, ack_port: u16) {
    DEVICE_ACK_PORT.store(ack_port, Ordering::Relaxed);
    DEVICE_IRQ.store(irq, Ordering::Relaxed);
    let (port, bit) = if irq < 8 {
        (PIC1, irq)
    } else {
        (PIC2, irq - 8)
    };
    outb(port + 1, inb(port + 1) & !(1 << bit));
}

fn in_service(pic: u16) -> u8 {
    outb(pic, 0x0b);
    inb(pic)
}

#[unsafe(no_mangle)]
extern "C" fn interrupt(irq: u32) {
    let irq = irq as u8;
    // A spurious IRQ 7 or 15 is not in service and takes no EOI from its own PIC.
    if irq == 7 && in_service(PIC1) & 0x80 == 0 {
        return;
    }
    if irq == 15 && in_service(PIC2) & 0x80 == 0 {
        outb(PIC1, 0x20);
        return;
    }
    if irq == DEVICE_IRQ.load(Ordering::Relaxed) {
        inb(DEVICE_ACK_PORT.load(Ordering::Relaxed));
    }
    if irq >= 8 {
        outb(PIC2, 0x20);
    }
    outb(PIC1, 0x20);
}

#[unsafe(no_mangle)]
extern "C" fn exception(frame: *const u64) -> ! {
    // SAFETY: The entry stub pushed the vector and an error code below the CPU's frame.
    let [vector, error, rip] = unsafe { [*frame, *frame.add(1), *frame.add(2)] };
    let cr2: u64;
    // SAFETY: Reading CR2 has no side effects.
    unsafe { asm!("mov {}, cr2", out(reg) cr2, options(nomem, nostack)) };
    let _ = core::fmt::write(
        &mut super::Console,
        format_args!("CPU exception {vector} (error {error:#x}) at {rip:#x}, cr2 {cr2:#x}\r\n"),
    );
    super::crash()
}

// KVM's time information for one CPU, which the hypervisor keeps current. Time is
// system_time plus the TSC cycles since tsc_timestamp, scaled by tsc_to_system_mul and
// tsc_shift. An odd version marks an update in progress.
#[repr(C, align(64))]
struct PvClock {
    version: u32,
    _pad: u32,
    tsc_timestamp: u64,
    system_time: u64,
    tsc_to_system_mul: u32,
    tsc_shift: i8,
    _flags: u8,
    _reserved: [u8; 2],
}

struct PvClockPage(UnsafeCell<PvClock>);

// SAFETY: Only the hypervisor writes the page, and readers check its version.
unsafe impl Sync for PvClockPage {}

static PVCLOCK: PvClockPage = PvClockPage(UnsafeCell::new(PvClock {
    version: 0,
    _pad: 0,
    tsc_timestamp: 0,
    system_time: 0,
    tsc_to_system_mul: 0,
    tsc_shift: 0,
    _flags: 0,
    _reserved: [0; 2],
}));

const MSR_KVM_SYSTEM_TIME_NEW: u32 = 0x4b56_4d01;
const KVM_FEATURE_CLOCKSOURCE2: u32 = 1 << 3;

static KVM_CLOCK: AtomicBool = AtomicBool::new(false);
// Without the KVM clock: the TSC at boot and its scale to nanoseconds.
static TSC_BASE: AtomicU64 = AtomicU64::new(0);
static TSC_MUL: AtomicU32 = AtomicU32::new(0);
static TSC_SHIFT: AtomicU32 = AtomicU32::new(0);
// The clock's reading at boot, which monotonic_ns subtracts.
static BOOT_NS: AtomicU64 = AtomicU64::new(0);

fn rdtsc() -> u64 {
    // SAFETY: Every x86_64 CPU has RDTSC, and it has no side effects.
    unsafe { _rdtsc() }
}

fn scale(cycles: u64, mul: u32, shift: i8) -> u64 {
    let cycles = if shift >= 0 {
        u128::from(cycles) << shift
    } else {
        u128::from(cycles >> -shift)
    };
    ((cycles * u128::from(mul)) >> 32) as u64
}

fn kvm_clock_available() -> bool {
    let signature = __cpuid(0x4000_0000);
    let name = [signature.ebx, signature.ecx, signature.edx];
    name == [0x4b4d_564b, 0x564b_4d56, 0x4d] // "KVMKVMKVM\0\0\0"
        && signature.eax >= 0x4000_0001
        && __cpuid(0x4000_0001).eax & KVM_FEATURE_CLOCKSOURCE2 != 0
}

/// Cycles per second of the TSC, counted over 50 ms of PIT channel 2.
fn tsc_hz() -> u64 {
    const COUNT: u16 = (PIT_HZ / 20) as u16;
    outb(0x61, (inb(0x61) & !0x02) | 0x01); // gate channel 2 on, speaker off
    outb(0x43, 0xb0); // channel 2, low then high byte, interrupt on terminal count
    outb(0x42, COUNT as u8);
    outb(0x42, (COUNT >> 8) as u8);
    let start = rdtsc();
    while inb(0x61) & 0x20 == 0 {
        core::hint::spin_loop();
    }
    (rdtsc() - start) * PIT_HZ / u64::from(COUNT)
}

/// Starts the monotonic clock: the KVM clock where the hypervisor offers it, otherwise the TSC
/// measured against the PIT. Either keeps counting while the guest is not running. Returns the
/// clock's name.
pub(super) fn clock_init() -> &'static str {
    if kvm_clock_available() {
        let address = PVCLOCK.0.get() as u64;
        // SAFETY: The page is static, aligned and identity-mapped, and bit 0 enables updates.
        unsafe {
            asm!("wrmsr", in("ecx") MSR_KVM_SYSTEM_TIME_NEW, in("eax") address as u32 | 1,
                in("edx") (address >> 32) as u32, options(nostack));
        }
        KVM_CLOCK.store(true, Ordering::Relaxed);
        BOOT_NS.store(clock_ns(), Ordering::Relaxed);
        "the KVM clock"
    } else {
        // Choose the shift that keeps the multiplier, 2^32 ns per (cycle << shift), below 2^32.
        let hz = tsc_hz().max(1);
        let shift = (0..63)
            .find(|&shift| u128::from(hz) << shift > 1_000_000_000)
            .unwrap();
        let mul = (1_000_000_000u128 << 32) / (u128::from(hz) << shift);
        TSC_MUL.store(mul as u32, Ordering::Relaxed);
        TSC_SHIFT.store(shift, Ordering::Relaxed);
        TSC_BASE.store(rdtsc(), Ordering::Relaxed);
        "the TSC"
    }
}

fn clock_ns() -> u64 {
    if !KVM_CLOCK.load(Ordering::Relaxed) {
        let cycles = rdtsc().wrapping_sub(TSC_BASE.load(Ordering::Relaxed));
        let shift = TSC_SHIFT.load(Ordering::Relaxed) as i8;
        return scale(cycles, TSC_MUL.load(Ordering::Relaxed), shift);
    }
    let page = PVCLOCK.0.get();
    loop {
        // SAFETY: The page is valid forever. The hypervisor bumps the version around updates, so
        // equal even versions before and after mean the fields in between are consistent.
        unsafe {
            let version = (&raw const (*page).version).read_volatile();
            core::sync::atomic::fence(Ordering::Acquire);
            let timestamp = (&raw const (*page).tsc_timestamp).read_volatile();
            let system_time = (&raw const (*page).system_time).read_volatile();
            let mul = (&raw const (*page).tsc_to_system_mul).read_volatile();
            let shift = (&raw const (*page).tsc_shift).read_volatile();
            let tsc = rdtsc();
            core::sync::atomic::fence(Ordering::Acquire);
            if version & 1 == 0 && (&raw const (*page).version).read_volatile() == version {
                return system_time.wrapping_add(scale(tsc.wrapping_sub(timestamp), mul, shift));
            }
        }
    }
}

/// Nanoseconds since clock_init.
pub(super) fn monotonic_ns() -> u64 {
    clock_ns().saturating_sub(BOOT_NS.load(Ordering::Relaxed))
}

/// Halts until `ready` holds or the clock reaches `deadline_ns`. The timer wakes the CPU every
/// millisecond and the network device whenever it uses a buffer.
pub(super) fn wait_until(deadline_ns: u64, ready: impl Fn() -> bool) {
    // The asm blocks may touch memory, so the compiler keeps the checks between them.
    loop {
        // SAFETY: With interrupts off, no wakeup can arrive between the check and the halt.
        // STI takes effect after the following instruction, so HLT is reached first.
        unsafe { asm!("cli", options(nostack)) };
        if ready() || monotonic_ns() >= deadline_ns {
            // SAFETY: Interrupts were on before this call.
            unsafe { asm!("sti", options(nostack)) };
            return;
        }
        // SAFETY: As above.
        unsafe { asm!("sti", "hlt", options(nostack)) };
    }
}

pub(super) fn halt() -> ! {
    loop {
        // SAFETY: Stops the CPU for good with interrupts off.
        unsafe { asm!("cli", "hlt", options(nomem, nostack)) };
    }
}

fn cmos(register: u8) -> u8 {
    outb(0x70, register);
    inb(0x71)
}

/// Seconds since the Unix epoch from the CMOS clock, which QEMU keeps in UTC.
pub(super) fn rtc_unix_seconds() -> i64 {
    let read = || {
        while cmos(0x0a) & 0x80 != 0 {
            core::hint::spin_loop();
        }
        [0x00, 0x02, 0x04, 0x07, 0x08, 0x09].map(cmos)
    };
    // Read until two passes agree, so no update lands in the middle of one.
    let mut fields = read();
    loop {
        let again = read();
        if again == fields {
            break;
        }
        fields = again;
    }
    let status = cmos(0x0b);
    let binary = |value: u8| {
        if status & 0x04 != 0 {
            value
        } else {
            (value >> 4) * 10 + (value & 0x0f)
        }
    };
    let [second, minute, hour, day, month, year] = fields;
    // In 12-hour mode, bit 7 marks PM and 12 stands for midnight or noon.
    let hour = if status & 0x02 != 0 {
        binary(hour)
    } else {
        binary(hour & 0x7f) % 12 + if hour & 0x80 != 0 { 12 } else { 0 }
    };
    let days = days_from_civil(
        2000 + i64::from(binary(year)),
        i64::from(binary(month)),
        i64::from(binary(day)),
    );
    days * 86_400
        + i64::from(hour) * 3600
        + i64::from(binary(minute)) * 60
        + i64::from(binary(second))
}

// Howard Hinnant's days_from_civil for the proleptic Gregorian calendar.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let year_of_era = year - era * 400;
    let day_of_year = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

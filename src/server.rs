//! Unikraft entry point and the Rust side of the single-threaded lwIP raw TCP adapter.

use core::ffi::{CStr, c_char, c_int, c_void};
use core::fmt::Write;
use core::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use core::panic::PanicInfo;
use core::{ptr, slice};

use crate::ipv6;
use crate::net::{Input, Net, Transport};

unsafe extern "C" {
    fn net_start(address: *const u8, prefix: u8, gateway: *const u8) -> c_int;
    fn net_step(context: *mut c_void) -> u32;
    fn net_peek(peer: *mut c_void, data: *mut *const u8) -> isize;
    fn net_consume(peer: *mut c_void, n: usize);
    fn net_write(peer: *mut c_void, bytes: *const u8, n: usize) -> usize;
    fn net_close(peer: *mut c_void) -> c_int;
    fn net_abort(peer: *mut c_void);
    fn netif_wait(timeout_ns: u64);
    fn uk_console_out(buf: *const c_char, len: usize) -> isize;
    fn uk_pm_syscrash() -> !;
    fn ukplat_monotonic_clock() -> u64;
    fn ukplat_wall_clock() -> u64;
}

const STATUS_INTERVAL_MS: u64 = 60_000;

fn monotonic_ns() -> u64 {
    // SAFETY: Unikraft initializes its monotonic clock before main.
    unsafe { ukplat_monotonic_clock() }
}

fn unix_seconds() -> i64 {
    // SAFETY: Unikraft's RTC-backed wall clock is initialized before main.
    unsafe { (ukplat_wall_clock() / 1_000_000_000) as i64 }
}

/// Supplies LWIP_RAND for TCP sequence numbers, ports and DHCP transaction IDs.
#[unsafe(no_mangle)]
extern "C" fn nostros_random() -> u32 {
    use core::arch::x86_64::{__cpuid, _rdrand64_step, _rdtsc};

    #[target_feature(enable = "rdrand")]
    fn rdrand() -> Option<u64> {
        let mut value = 0;
        // RDRAND can fail transiently while the hardware reseeds.
        (0..10).find_map(|_| (_rdrand64_step(&mut value) == 1).then_some(value))
    }

    // CPUID leaf 1 reports RDRAND in bit 30 of ECX.
    let hardware = if __cpuid(1).ecx & (1 << 30) != 0 {
        // SAFETY: The CPU supports RDRAND.
        unsafe { rdrand() }
    } else {
        None
    };
    // SAFETY: RDTSC is available on every x86_64 CPU.
    let tsc = unsafe { _rdtsc() };
    let seed = hardware.unwrap_or(0) ^ tsc.rotate_left(32) ^ monotonic_ns() ^ unix_seconds() as u64;
    (seed ^ (seed >> 32)) as u32
}

/// C keeps this handle valid even after a reset, until we close or abort it.
struct Peer(*mut c_void);

impl Transport for Peer {
    fn input(&mut self) -> Input<'_> {
        let mut data = ptr::null();
        // SAFETY: self owns the peer. A positive length borrows its first pbuf until consume.
        match unsafe { net_peek(self.0, &mut data) } {
            n if n > 0 => Input::Bytes(unsafe { slice::from_raw_parts(data, n as usize) }),
            0 => Input::Pending,
            -1 => Input::Eof,
            _ => Input::Reset,
        }
    }

    fn consume(&mut self, used: usize) {
        // SAFETY: used is at most the length of the preceding input slice.
        unsafe { net_consume(self.0, used) };
    }

    fn write(&mut self, bytes: &[u8]) -> usize {
        // SAFETY: lwIP copies the accepted bytes before returning.
        unsafe { net_write(self.0, bytes.as_ptr(), bytes.len()) }
    }

    fn close(&mut self) -> bool {
        // SAFETY: a successful close consumes the handle; otherwise the peer remains ours.
        if unsafe { net_close(self.0) } == 0 {
            return false;
        }
        self.0 = ptr::null_mut();
        true
    }
}

impl Drop for Peer {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: the handle has not been consumed by close.
            unsafe { net_abort(self.0) };
        }
    }
}

/// lwIP delivers established connections here while net_step holds its exclusive context.
#[unsafe(no_mangle)]
unsafe extern "C" fn relay_accepted(context: *mut c_void, peer: *mut c_void) -> c_int {
    // SAFETY: main passes its Net to net_step for the duration of this synchronous callback.
    let net = unsafe { &mut *context.cast::<Net<Peer>>() };
    c_int::from(net.accept(Peer(peer), monotonic_ns() / 1_000_000))
}

fn log(message: &[u8]) {
    // SAFETY: The buffer is readable for its entire length during the call.
    unsafe { uk_console_out(message.as_ptr().cast(), message.len()) };
}

struct Console;

impl Write for Console {
    fn write_str(&mut self, message: &str) -> core::fmt::Result {
        log(message.as_bytes());
        Ok(())
    }
}

#[unsafe(no_mangle)]
unsafe extern "C" fn relay_address(family: u8, bytes: *const u8, prefix: u8, added: c_int) {
    // SAFETY: lwIP provides the network-order bytes of the indicated address family.
    let address = match family {
        4 => IpAddr::V4(Ipv4Addr::from(unsafe { *bytes.cast::<[u8; 4]>() })),
        6 => IpAddr::V6(Ipv6Addr::from(unsafe { *bytes.cast::<[u8; 16]>() })),
        _ => return,
    };
    let _ = if added != 0 {
        writeln!(Console, "Listening on {address}/{prefix}, port 80\r")
    } else if address.is_ipv4() {
        writeln!(Console, "Lost the DHCP lease\r")
    } else {
        writeln!(Console, "Lost IPv6 address {address}/{prefix}\r")
    };
}

/// Reads nostros.ipv6= from the kernel command line, which ukboot splits into argv.
fn static_ipv6(argc: c_int, argv: *mut *mut c_char) -> Option<ipv6::Static> {
    // SAFETY: ukboot passes argc NUL-terminated strings that live for the whole run.
    let args = (0..argc as usize).map(|i| unsafe { CStr::from_ptr(*argv.add(i)) }.to_bytes());
    let value = ipv6::find_param(args)?;
    match ipv6::parse_static(value) {
        Ok(config) => {
            let (address, prefix, gateway) = (config.address, config.prefix, config.gateway);
            let _ = writeln!(
                Console,
                "Using IPv6 address {address}/{prefix} via {gateway}\r"
            );
            Some(config)
        }
        Err(reason) => {
            let _ = writeln!(
                Console,
                "Ignoring nostros.ipv6={}: {reason}\r",
                value.escape_ascii()
            );
            None
        }
    }
}

#[unsafe(no_mangle)]
extern "C" fn main(argc: c_int, argv: *mut *mut c_char) -> c_int {
    let boot_ms = monotonic_ns() / 1_000_000;
    if !crate::heap::reserved() {
        log(b"Not enough memory for the relay heap\r\n");
        return 1;
    }
    let config = static_ipv6(argc, argv);
    let status = match config {
        // SAFETY: net_start copies both 16-byte addresses before returning.
        Some(c) => unsafe {
            net_start(
                c.address.octets().as_ptr(),
                c.prefix,
                c.gateway.octets().as_ptr(),
            )
        },
        // SAFETY: null requests SLAAC.
        None => unsafe { net_start(ptr::null(), 0, ptr::null()) },
    };
    if status < 0 {
        let _ = writeln!(Console, "Failed to start the network ({status})\r");
        return 1;
    }
    let mut net = Net::<Peer>::new();
    log(b"Waiting for a DHCP lease\r\n");
    let mut next_status_ms = boot_ms + STATUS_INTERVAL_MS;
    loop {
        // SAFETY: callbacks only borrow net inside this call on the main thread.
        let delay_ms = unsafe { net_step((&raw mut net).cast()) };
        let now_ns = monotonic_ns();
        let now_ms = now_ns / 1_000_000;
        let stack_deadline =
            (delay_ms != u32::MAX).then(|| now_ns.saturating_add(u64::from(delay_ms) * 1_000_000));
        let app_deadline = net
            .service(now_ms, unix_seconds())
            .map(|ms| ms.saturating_mul(1_000_000));
        if now_ms >= next_status_ms {
            let uptime_s = (now_ms - boot_ms) / 1000;
            let _ = writeln!(Console, "{}\r", net.status(uptime_s));
            next_status_ms = now_ms + STATUS_INTERVAL_MS;
        }
        let timeout = stack_deadline
            .into_iter()
            .chain(app_deadline)
            .chain([next_status_ms.saturating_mul(1_000_000)])
            .min()
            .map_or(u64::MAX, |at| at.saturating_sub(monotonic_ns()));
        if timeout > 0 {
            // SAFETY: only the main thread waits on this device.
            unsafe { netif_wait(timeout) };
        }
    }
}

#[panic_handler]
fn panic(info: &PanicInfo<'_>) -> ! {
    if let Some(location) = info.location() {
        let _ = writeln!(Console, "Relay panic at {location}");
    }
    // SAFETY: Unikraft's crash handler takes no arguments and never returns.
    unsafe { uk_pm_syscrash() }
}

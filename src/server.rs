use crate::{
    connection::Connection,
    relay::{self, Relay},
    sync::Mutex,
};
use core::ffi::{c_char, c_int, c_void};
use core::panic::PanicInfo;
use core::ptr;

unsafe extern "C" {
    fn http_listen(port: u16, max_clients: u32) -> c_int;
    fn http_set_read_timeout(fd: c_int, ms: u32) -> c_int;
    fn http_set_write_timeout(fd: c_int, ms: u32) -> c_int;
    fn http_start_client(fd: c_int);
    fn lwip_accept(fd: c_int, address: *mut c_void, len: *mut u32) -> c_int;
    fn http_recv(fd: c_int, buf: *mut u8, len: usize, nonblocking: c_int) -> isize;
    fn lwip_send(fd: c_int, buf: *const u8, len: usize, flags: c_int) -> isize;
    fn uk_console_out(buf: *const c_char, len: usize) -> isize;
    fn uk_pm_syscrash() -> !;
    fn ukplat_monotonic_clock() -> u64;
    fn ukplat_wall_clock() -> u64;
    fn uk_sched_thread_sleep(nanoseconds: u64);
    fn http_yield();
}

fn monotonic_ms() -> u64 {
    // SAFETY: Unikraft initializes its monotonic nanosecond clock before starting the listener.
    unsafe { ukplat_monotonic_clock() / 1_000_000 }
}

fn unix_seconds() -> i64 {
    // SAFETY: Unikraft's RTC-backed wall clock is initialized before main.
    unsafe { (ukplat_wall_clock() / 1_000_000_000) as i64 }
}

// Connection state stays in each worker. Only relay state is shared across workers.
static RELAY: Mutex<Relay> = Mutex::new(Relay::new());
const POLL_MS: u32 = 50;

struct Socket(c_int);

#[derive(Debug)]
enum SocketError {
    Timeout,
    Disconnected,
}

impl Socket {
    fn read(&mut self, buf: &mut [u8], nonblocking: bool) -> Result<usize, SocketError> {
        // SAFETY: lwIP writes at most buf.len() bytes during this call.
        let count = unsafe { http_recv(self.0, buf.as_mut_ptr(), buf.len(), nonblocking.into()) };
        if count == -2 {
            return Err(SocketError::Timeout);
        }
        usize::try_from(count).map_err(|_| SocketError::Disconnected)
    }

    fn write_all(&mut self, mut buf: &[u8]) -> Result<(), SocketError> {
        let deadline = monotonic_ms() + 3000;
        while !buf.is_empty() {
            let remaining = deadline.saturating_sub(monotonic_ms());
            if remaining == 0 {
                return Err(SocketError::Timeout);
            }
            // Bound each blocking send by the time left, so the whole write stays within 3 s.
            // SAFETY: The worker owns this open socket.
            if unsafe { http_set_write_timeout(self.0, remaining as u32) } < 0 {
                return Err(SocketError::Disconnected);
            }
            // SAFETY: lwIP reads at most buf.len() bytes during this call.
            let count = unsafe { lwip_send(self.0, buf.as_ptr(), buf.len(), 0) };
            if count <= 0 {
                return Err(SocketError::Disconnected);
            }
            buf = &buf[count as usize..];
        }
        Ok(())
    }
}

fn serve(socket: &mut Socket, connection: &mut Connection) -> Result<(), SocketError> {
    // Short reads let the worker notice deadlines and live deliveries.
    // SAFETY: The worker owns this socket.
    if unsafe { http_set_read_timeout(socket.0, POLL_MS) } < 0 {
        return Err(SocketError::Disconnected);
    }
    let mut input = [0; 2048];
    let mut unread = &[][..];
    loop {
        connection.handle_timeout(monotonic_ms());
        let output = connection.output(&mut RELAY.lock());
        let sent = output.len();
        socket.write_all(output)?;
        connection.consume(sent);
        if connection.is_closed() {
            return Ok(());
        }
        // At most one socket read per turn lets deliveries interleave with partial input.
        if unread.is_empty() {
            let pending = !connection.output(&mut RELAY.lock()).is_empty();
            let len = match socket.read(&mut input, pending) {
                Ok(0) => return Ok(()),
                Ok(len) => len,
                Err(SocketError::Timeout) => 0,
                Err(error) => return Err(error),
            };
            unread = &input[..len];
        }
        let used = connection.receive(&mut RELAY.lock(), unread, monotonic_ms(), unix_seconds());
        unread = &unread[used..];
        // SAFETY: This is a worker on Unikraft's cooperative scheduler.
        unsafe { http_yield() };
    }
}

#[unsafe(no_mangle)]
extern "C" fn http_serve(fd: c_int) {
    let mut connection = Connection::new(monotonic_ms());
    let _ = serve(&mut Socket(fd), &mut connection);
    connection.release(&mut RELAY.lock());
}

fn log(message: &[u8]) {
    // SAFETY: The buffer is readable for its entire length during the call.
    unsafe { uk_console_out(message.as_ptr().cast(), message.len()) };
}

#[unsafe(no_mangle)]
extern "C" fn main(_argc: c_int, _argv: *mut *mut c_char) -> c_int {
    // SAFETY: Unikraft initializes lwIP before calling main.
    let listener = unsafe { http_listen(80, relay::MAX_SESSIONS as u32 + 4) };
    if listener < 0 {
        log(b"Failed to listen on port 80\r\n");
        return 1;
    }
    log(b"Listening on port 80\r\n");
    loop {
        // SAFETY: The listener is open. Null address arguments discard peer details.
        let client = unsafe { lwip_accept(listener, ptr::null_mut(), ptr::null_mut()) };
        if client < 0 {
            log(b"Failed to accept connection\r\n");
            // SAFETY: Sleep this listener thread while existing workers release resources.
            unsafe { uk_sched_thread_sleep(1_000_000_000) };
            continue;
        }
        // SAFETY: Transfer ownership of this accepted socket to its worker.
        unsafe { http_start_client(client) };
    }
}

#[panic_handler]
fn panic(info: &PanicInfo<'_>) -> ! {
    use core::fmt::Write;

    struct Console;
    impl Write for Console {
        fn write_str(&mut self, message: &str) -> core::fmt::Result {
            log(message.as_bytes());
            Ok(())
        }
    }
    if let Some(location) = info.location() {
        let _ = writeln!(Console, "Relay panic at {location}");
    }
    // SAFETY: Unikraft's crash handler takes no arguments and never returns.
    unsafe { uk_pm_syscrash() }
}

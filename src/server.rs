use crate::{relay, session, websocket};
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
    pub(crate) fn http_yield();
}

pub(crate) fn monotonic_ms() -> u64 {
    // SAFETY: Unikraft initializes its monotonic nanosecond clock before starting the listener.
    unsafe { ukplat_monotonic_clock() / 1_000_000 }
}

pub(crate) fn unix_seconds() -> i64 {
    // SAFETY: Unikraft's RTC-backed wall clock is initialized before main.
    unsafe { (ukplat_wall_clock() / 1_000_000_000) as i64 }
}

const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 14\r\nConnection: close\r\n\r\n";
const BODY: &[u8] = b"Hello, world!\n";
const BAD_REQUEST: &[u8] =
    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const UPGRADE_REQUIRED: &[u8] = b"HTTP/1.1 426 Upgrade Required\r\nSec-WebSocket-Version: 13\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const NOT_FOUND: &[u8] =
    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const METHOD_NOT_ALLOWED: &[u8] = b"HTTP/1.1 405 Method Not Allowed\r\nAllow: GET, HEAD\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const HEADERS_TOO_LARGE: &[u8] = b"HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const UNAVAILABLE: &[u8] =
    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

pub(crate) struct Socket<'a> {
    fd: c_int,
    // Bytes received after the HTTP header, before switching to WebSocket frames.
    buffered: &'a [u8],
}

#[derive(Debug)]
pub(crate) enum SocketError {
    Timeout,
    Disconnected,
}

impl Socket<'_> {
    pub(crate) fn read(&mut self, buf: &mut [u8], nonblocking: bool) -> Result<usize, SocketError> {
        if !self.buffered.is_empty() {
            let count = self.buffered.len().min(buf.len());
            let (bytes, rest) = self.buffered.split_at(count);
            buf[..count].copy_from_slice(bytes);
            self.buffered = rest;
            return Ok(count);
        }
        // SAFETY: lwIP writes at most buf.len() bytes during this call.
        let count = unsafe { http_recv(self.fd, buf.as_mut_ptr(), buf.len(), nonblocking.into()) };
        if count == -2 {
            return Err(SocketError::Timeout);
        }
        usize::try_from(count).map_err(|_| SocketError::Disconnected)
    }

    pub(crate) fn write_all(&mut self, mut buf: &[u8]) -> Result<(), SocketError> {
        let deadline = monotonic_ms() + 3000;
        while !buf.is_empty() {
            let remaining = deadline.saturating_sub(monotonic_ms());
            if remaining == 0 {
                return Err(SocketError::Timeout);
            }
            // Bound each blocking send by the time left, so the whole write stays within 3 s.
            // SAFETY: The worker owns this open socket.
            if unsafe { http_set_write_timeout(self.fd, remaining as u32) } < 0 {
                return Err(SocketError::Disconnected);
            }
            // SAFETY: lwIP reads at most buf.len() bytes during this call.
            let count = unsafe { lwip_send(self.fd, buf.as_ptr(), buf.len(), 0) };
            if count <= 0 {
                return Err(SocketError::Disconnected);
            }
            buf = &buf[count as usize..];
        }
        Ok(())
    }
}

fn serve_websocket(socket: &mut Socket<'_>, head: &[u8]) -> Result<(), SocketError> {
    let response = match websocket::handshake(head) {
        Ok(response) => response,
        Err(websocket::HandshakeError::BadRequest) => return socket.write_all(BAD_REQUEST),
        Err(websocket::HandshakeError::Version) => return socket.write_all(UPGRADE_REQUIRED),
    };
    let Some(session) = session::Session::open() else {
        return socket.write_all(UNAVAILABLE);
    };
    // SAFETY: This worker owns the socket throughout the session.
    if unsafe { http_set_read_timeout(socket.fd, session::POLL_MS) } < 0 {
        return Err(SocketError::Disconnected);
    }
    socket.write_all(response.as_bytes())?;
    session.run(socket)
}

#[unsafe(no_mangle)]
extern "C" fn http_serve(fd: c_int) {
    // SAFETY: The worker owns this accepted socket until http_serve returns.
    if unsafe { http_set_read_timeout(fd, 3000) } < 0 {
        return;
    }
    let mut socket = Socket { fd, buffered: &[] };
    let mut request = [0; 4096];
    let mut used: usize = 0;
    let deadline = monotonic_ms() + 3000;
    let head_len = loop {
        if monotonic_ms() >= deadline {
            return;
        }
        let Ok(count) = socket.read(&mut request[used..], false) else {
            return;
        };
        if count == 0 {
            return;
        }
        let start = used.saturating_sub(3);
        used += count;
        if let Some(end) = request[start..used]
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
        {
            break start + end + 4;
        }
        if used == request.len() {
            let _ = socket.write_all(HEADERS_TOO_LARGE);
            return;
        }
    };
    let head = &request[..head_len];
    let line = head.split(|&b| b == b'\r').next().unwrap_or_default();
    let mut parts = line.split(|&b| b == b' ');
    let fields = (parts.next(), parts.next(), parts.next(), parts.next());
    let (Some(method), Some(target), Some(b"HTTP/1.0" | b"HTTP/1.1"), None) = fields else {
        let _ = socket.write_all(BAD_REQUEST);
        return;
    };
    let path = target.split(|&b| b == b'?').next().unwrap_or_default();
    let (headers, body): (&[u8], &[u8]) = match (method, path) {
        _ if method.is_empty() || !path.starts_with(b"/") => (BAD_REQUEST, b""),
        (b"GET", b"/") if websocket::requested(head) => {
            socket.buffered = &request[head_len..used];
            let _ = serve_websocket(&mut socket, head);
            return;
        }
        (b"GET", b"/") => (OK, BODY),
        (b"HEAD", b"/") => (OK, b""),
        (b"GET" | b"HEAD", _) => (NOT_FOUND, b""),
        _ => (METHOD_NOT_ALLOWED, b""),
    };
    if socket.write_all(headers).is_ok() {
        let _ = socket.write_all(body);
    }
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

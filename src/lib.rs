#![no_std]

use core::ffi::{c_char, c_int, c_void};
use core::panic::PanicInfo;
use core::ptr;

unsafe extern "C" {
    fn http_listen(port: u16) -> c_int;
    fn http_set_read_timeout(fd: c_int) -> c_int;
    fn lwip_accept(fd: c_int, address: *mut c_void, len: *mut u32) -> c_int;
    fn lwip_recv(fd: c_int, buf: *mut u8, len: usize, flags: c_int) -> isize;
    fn lwip_send(fd: c_int, buf: *const u8, len: usize, flags: c_int) -> isize;
    fn lwip_close(fd: c_int) -> c_int;
    fn uk_console_out(buf: *const c_char, len: usize) -> isize;
    fn uk_pm_syscrash() -> !;
}

const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 14\r\nConnection: close\r\n\r\n";
const BODY: &[u8] = b"Hello, world!\n";
const BAD_REQUEST: &[u8] =
    b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const NOT_FOUND: &[u8] =
    b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const METHOD_NOT_ALLOWED: &[u8] = b"HTTP/1.1 405 Method Not Allowed\r\nAllow: GET, HEAD\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
const HEADERS_TOO_LARGE: &[u8] = b"HTTP/1.1 431 Request Header Fields Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";

fn send_all(fd: c_int, mut data: &[u8]) -> bool {
    while !data.is_empty() {
        // SAFETY: lwIP reads at most data.len() bytes during this call.
        let sent = unsafe { lwip_send(fd, data.as_ptr(), data.len(), 0) };
        if sent <= 0 {
            return false;
        }
        data = &data[sent as usize..];
    }
    true
}

fn serve(fd: c_int) {
    // SAFETY: The caller owns this accepted socket until serve returns.
    if unsafe { http_set_read_timeout(fd) } < 0 {
        return;
    }
    let mut request = [0; 4096];
    let mut used: usize = 0;
    loop {
        let tail = &mut request[used..];
        // SAFETY: tail is writable for the supplied length.
        let count = unsafe { lwip_recv(fd, tail.as_mut_ptr(), tail.len(), 0) };
        if count <= 0 {
            return;
        }
        let start = used.saturating_sub(3);
        used += count as usize;
        if request[start..used].windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
        if used == request.len() {
            send_all(fd, HEADERS_TOO_LARGE);
            return;
        }
    }
    let line = request[..used]
        .split(|&b| b == b'\r')
        .next()
        .unwrap_or_default();
    let mut parts = line.split(|&b| b == b' ');
    let fields = (parts.next(), parts.next(), parts.next(), parts.next());
    let (Some(method), Some(target), Some(b"HTTP/1.0" | b"HTTP/1.1"), None) = fields else {
        send_all(fd, BAD_REQUEST);
        return;
    };
    let path = target.split(|&b| b == b'?').next().unwrap_or_default();
    let (headers, body): (&[u8], &[u8]) = match (method, path) {
        _ if method.is_empty() || !path.starts_with(b"/") => (BAD_REQUEST, b""),
        (b"GET", b"/") => (OK, BODY),
        (b"HEAD", b"/") => (OK, b""),
        (b"GET" | b"HEAD", _) => (NOT_FOUND, b""),
        _ => (METHOD_NOT_ALLOWED, b""),
    };
    if send_all(fd, headers) {
        send_all(fd, body);
    }
}

fn log(message: &[u8]) {
    // SAFETY: The buffer is readable for its entire length during the call.
    unsafe { uk_console_out(message.as_ptr().cast(), message.len()) };
}

#[unsafe(no_mangle)]
extern "C" fn main(_argc: c_int, _argv: *mut *mut c_char) -> c_int {
    // SAFETY: Unikraft initializes lwIP before calling main.
    let listener = unsafe { http_listen(80) };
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
            continue;
        }
        serve(client);
        // SAFETY: Each accepted socket is closed once, after its response.
        unsafe { lwip_close(client) };
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    // SAFETY: Unikraft's crash handler takes no arguments and never returns.
    unsafe { uk_pm_syscrash() }
}

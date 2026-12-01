#![no_std]

use core::ffi::{c_char, c_int, c_void};
use core::panic::PanicInfo;
use core::ptr;

use embedded_io::{ErrorKind, ErrorType, Read, Write};
use embedded_io_websocket::{
    Error, FramerError, FramerState, ReadResult, Request,
    WebSocketSendMessageType::{Binary, Text},
    WebSocketServer,
    blocking::Framer,
};

unsafe extern "C" {
    fn http_listen(port: u16) -> c_int;
    fn http_set_read_timeout(fd: c_int, seconds: c_int) -> c_int;
    fn http_start_client(fd: c_int);
    fn lwip_accept(fd: c_int, address: *mut c_void, len: *mut u32) -> c_int;
    fn lwip_recv(fd: c_int, buf: *mut u8, len: usize, flags: c_int) -> isize;
    fn lwip_send(fd: c_int, buf: *const u8, len: usize, flags: c_int) -> isize;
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

struct Socket<'a> {
    fd: c_int,
    // Bytes received after the HTTP header, before switching to WebSocket frames.
    buffered: &'a [u8],
}

impl ErrorType for Socket<'_> {
    type Error = ErrorKind;
}

impl Read for Socket<'_> {
    fn read(&mut self, buf: &mut [u8]) -> Result<usize, ErrorKind> {
        if !self.buffered.is_empty() || buf.is_empty() {
            return Ok(self.buffered.read(buf).unwrap());
        }
        // SAFETY: lwIP writes at most buf.len() bytes during this call.
        let count = unsafe { lwip_recv(self.fd, buf.as_mut_ptr(), buf.len(), 0) };
        usize::try_from(count).map_err(|_| ErrorKind::Other)
    }
}

impl Write for Socket<'_> {
    fn write(&mut self, buf: &[u8]) -> Result<usize, ErrorKind> {
        // SAFETY: lwIP reads at most buf.len() bytes during this call.
        let count = unsafe { lwip_send(self.fd, buf.as_ptr(), buf.len(), 0) };
        if count == 0 && !buf.is_empty() {
            return Err(ErrorKind::WriteZero);
        }
        usize::try_from(count).map_err(|_| ErrorKind::Other)
    }

    fn flush(&mut self) -> Result<(), ErrorKind> {
        Ok(())
    }
}

fn websocket_requested(head: &[u8]) -> bool {
    head.split(|&b| b == b'\n').skip(1).any(|line| {
        let mut parts = line.splitn(2, |&b| b == b':');
        let name = parts.next().unwrap_or_default();
        let value = parts.next().unwrap_or_default();
        name.eq_ignore_ascii_case(b"Sec-WebSocket-Key")
            || name.eq_ignore_ascii_case(b"Sec-WebSocket-Version")
            || (name.eq_ignore_ascii_case(b"Upgrade")
                && value
                    .split(|&b| b == b',')
                    .any(|token| token.trim_ascii().eq_ignore_ascii_case(b"websocket")))
    })
}

fn serve_websocket(socket: &mut Socket<'_>, head: &[u8]) -> Result<(), FramerError<ErrorKind>> {
    let Ok((request, _)) = Request::read(head) else {
        return socket.write_all(BAD_REQUEST).map_err(FramerError::Io);
    };
    let mut websocket = WebSocketServer::new_server();
    let mut output = [0; 512];
    let len = match websocket.server_accept(&request, None, &mut output) {
        Ok(len) => len,
        Err(Error::NotAnUpgrade(len)) => {
            return socket.write_all(&output[..len]).map_err(FramerError::Io);
        }
        Err(error) => return Err(FramerError::WebSocket(error)),
    };
    // SAFETY: This worker owns the socket. Zero disables the HTTP header timeout.
    if unsafe { http_set_read_timeout(socket.fd, 0) } < 0 {
        return Err(FramerError::Io(ErrorKind::Other));
    }
    socket.write_all(&output[..len]).map_err(FramerError::Io)?;

    let mut input = [0; 512];
    let mut message = [0; 4096];
    let mut state = FramerState::new();
    let mut framer = Framer::new(&mut input, &mut state, &mut output, &mut websocket);
    framer.write(socket, Text, true, BODY)?;
    loop {
        let (kind, data) = match framer.read(socket, &mut message)? {
            ReadResult::Text(text) => (Text, text.as_bytes()),
            ReadResult::Binary(bytes) => (Binary, bytes),
            ReadResult::Pong(_) => continue,
            ReadResult::Closed { .. } | ReadResult::Disconnected => return Ok(()),
        };
        framer.write(socket, kind, true, data)?;
    }
}

#[unsafe(no_mangle)]
extern "C" fn http_serve(fd: c_int) {
    // SAFETY: The worker owns this accepted socket until http_serve returns.
    if unsafe { http_set_read_timeout(fd, 3) } < 0 {
        return;
    }
    let mut socket = Socket { fd, buffered: &[] };
    let mut request = [0; 4096];
    let mut used: usize = 0;
    let head_len = loop {
        let Ok(count) = socket.read(&mut request[used..]) else {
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
        (b"GET", b"/") if websocket_requested(head) => {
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
        // SAFETY: Transfer ownership of this accepted socket to its worker.
        unsafe { http_start_client(client) };
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    // SAFETY: Unikraft's crash handler takes no arguments and never returns.
    unsafe { uk_pm_syscrash() }
}

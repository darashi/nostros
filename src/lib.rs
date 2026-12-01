#![no_std]

use core::ffi::{c_char, c_int};
use core::panic::PanicInfo;

unsafe extern "C" {
    fn uk_console_out(buf: *const c_char, len: usize) -> isize;
    fn uk_pm_syscrash() -> !;
}

#[unsafe(no_mangle)]
extern "C" fn main(_argc: c_int, _argv: *mut *mut c_char) -> c_int {
    let message = b"Hello, world!\r\n";
    // SAFETY: The buffer is readable for its entire length during the call.
    unsafe { uk_console_out(message.as_ptr().cast(), message.len()) };
    0
}

#[panic_handler]
fn panic(_info: &PanicInfo<'_>) -> ! {
    // SAFETY: Unikraft's crash handler takes no arguments and never returns.
    unsafe { uk_pm_syscrash() }
}

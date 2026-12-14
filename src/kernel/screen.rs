//! Mirrors the console on the VGA text screen, for VPS consoles that show the display rather
//! than the serial port. Booted from the ISO under BIOS, Limine leaves EGA text mode and
//! describes it in the Multiboot information even though the kernel does not ask for a video
//! mode. Under UEFI and from QEMU's own Multiboot loader there is no text screen, so the
//! console stays serial-only there.

use core::ptr;

use super::cpu;
use crate::sync::Mutex;

/// The framebuffer fields of the Multiboot information, from framebuffer_addr on.
#[repr(C)]
pub(super) struct Framebuffer {
    addr: [u32; 2],
    pitch: u32,
    width: u32,
    height: u32,
    bpp: u8,
    kind: u8,
}

const EGA_TEXT: u8 = 2;
const ATTRIBUTE: u16 = 0x07 << 8; // light grey on black
const BLANK: u16 = b' ' as u16 | ATTRIBUTE;

struct Screen {
    cells: *mut u16,
    columns: usize,
    rows: usize,
    column: usize,
    row: usize,
}

// SAFETY: The text buffer belongs to the Screen, and its mutex serializes access.
unsafe impl Send for Screen {}

static SCREEN: Mutex<Option<Screen>> = Mutex::new(None);

/// Starts mirroring the console if the loader left EGA text mode.
pub(super) fn init(info: &Framebuffer) {
    let addr = u64::from(info.addr[0]) | u64::from(info.addr[1]) << 32;
    let (columns, rows) = (info.width as usize, info.height as usize);
    // Only the first 4 GiB are mapped.
    if info.kind != EGA_TEXT
        || info.bpp != 16
        || info.pitch as usize != columns * 2
        || columns == 0
        || rows == 0
        || addr == 0
        || addr.saturating_add((columns * rows * 2) as u64) > 1 << 32
    {
        return;
    }
    let screen = Screen {
        cells: addr as *mut u16,
        columns,
        rows,
        column: 0,
        row: 0,
    };
    screen.clear(0..rows);
    screen.move_cursor();
    *SCREEN.lock() = Some(screen);
}

/// Shows console output on the screen. A write that interrupted another one, such as an
/// exception's report, appears only on the serial port.
pub(super) fn write(bytes: &[u8]) {
    let Some(mut screen) = SCREEN.try_lock() else {
        return;
    };
    let Some(screen) = screen.as_mut() else {
        return;
    };
    for &byte in bytes {
        screen.put(byte);
    }
    screen.move_cursor();
}

impl Screen {
    fn put(&mut self, byte: u8) {
        match byte {
            b'\r' => self.column = 0,
            b'\n' => self.line_feed(),
            _ => {
                if self.column == self.columns {
                    self.column = 0;
                    self.line_feed();
                }
                let byte = if (b' '..=b'~').contains(&byte) {
                    byte
                } else {
                    b'?'
                };
                // SAFETY: The cell lies within the text buffer of columns * rows cells.
                unsafe {
                    let at = self.cells.add(self.row * self.columns + self.column);
                    at.write_volatile(u16::from(byte) | ATTRIBUTE);
                }
                self.column += 1;
            }
        }
    }

    fn line_feed(&mut self) {
        if self.row + 1 < self.rows {
            self.row += 1;
            return;
        }
        // SAFETY: Both ranges lie within the text buffer.
        unsafe {
            ptr::copy(
                self.cells.add(self.columns),
                self.cells,
                (self.rows - 1) * self.columns,
            );
        }
        self.clear(self.rows - 1..self.rows);
    }

    fn clear(&self, rows: core::ops::Range<usize>) {
        for cell in rows.start * self.columns..rows.end * self.columns {
            // SAFETY: The cell lies within the text buffer.
            unsafe { self.cells.add(cell).write_volatile(BLANK) };
        }
    }

    /// Puts the blinking cursor where the next character goes.
    fn move_cursor(&self) {
        let position = (self.row * self.columns + self.column.min(self.columns - 1)) as u16;
        for (index, value) in [(0x0f, position as u8), (0x0e, (position >> 8) as u8)] {
            cpu::outb(0x3d4, index);
            cpu::outb(0x3d5, value);
        }
    }
}

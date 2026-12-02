extern crate alloc;

// The signer in `fixture` uses SHA-256 and checks its signatures, but not SHA-1.
#[allow(dead_code, unused_imports)]
#[path = "../../src/crypto/mod.rs"]
mod crypto;
mod events;
mod fixture;
mod ipv6;
#[path = "../../src/json.rs"]
mod json;
mod live;
mod pool;
mod wire;

use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Seek};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener};
use std::os::unix::fs::{FileExt, OpenOptionsExt};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

struct Guest {
    addr: SocketAddr,
    /// The host end of the forward to the guest's IPv6 address, behind passt.
    addr6: Option<SocketAddr>,
    process: Child,
    serial: File,
}

// passt's fd00::/64 prefix with the interface identifier from QEMU's default MAC.
const AUTOCONFIGURED: &str = "fd00::5054:ff:fe12:3456";

impl Guest {
    /// Boots behind QEMU's user network, which forwards IPv4 only.
    fn boot() -> Self {
        Self::start(None)
    }

    /// Boots behind passt, which forwards the port on ::1 to `ipv6` in the guest as well as the
    /// port on 127.0.0.1, and passes `append` on the kernel command line.
    fn boot_dual_stack(ipv6: &str, append: &str) -> Self {
        Self::start(Some((ipv6, append)))
    }

    fn start(dual_stack: Option<(&str, &str)>) -> Self {
        // Keep concurrent tests from picking the same port before QEMU binds it.
        static STARTING: Mutex<()> = Mutex::new(());
        let _starting = STARTING.lock().unwrap_or_else(|poison| poison.into_inner());
        let port = free_port(dual_stack.is_some());
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let addr6 = dual_stack.map(|_| SocketAddr::from((Ipv6Addr::LOCALHOST, port)));
        let runner =
            env::var_os("NOSTROS_RUNNER").expect("run the guest tests with nix flake check");
        let serial = serial_log();
        let mut command = Command::new(runner);
        command.env("PORT", port.to_string());
        if let Some((ipv6, append)) = dual_stack {
            command.env("NET", "passt").env("GUEST_IPV6", ipv6);
            if !append.is_empty() {
                command.args(["-append", append]);
            }
        }
        let process = command
            .stdin(Stdio::null())
            .stdout(serial.try_clone().unwrap())
            .stderr(serial.try_clone().unwrap())
            .spawn()
            .expect("start QEMU");
        let mut guest = Self {
            addr,
            addr6,
            process,
            serial,
        };
        let deadline = Instant::now() + Duration::from_secs(30);
        for addr in [Some(addr), addr6].into_iter().flatten() {
            loop {
                if let Some(status) = guest.process.try_wait().unwrap() {
                    panic!("QEMU exited during startup: {status}");
                }
                if matches!(wire::request(addr, "GET", "/", &[]), Ok((200, body)) if body == b"Please use a Nostr client to connect.\n")
                {
                    break;
                }
                assert!(
                    Instant::now() < deadline,
                    "guest did not become ready on {addr}"
                );
                thread::sleep(Duration::from_millis(100));
            }
        }
        guest
    }

    /// What the guest has written to its serial console so far.
    fn serial_output(&self) -> String {
        let mut output = Vec::new();
        let mut buffer = [0; 4096];
        // Positional reads leave the offset that QEMU writes at alone.
        while let Ok(n @ 1..) = self.serial.read_at(&mut buffer, output.len() as u64) {
            output.extend_from_slice(&buffer[..n]);
        }
        String::from_utf8_lossy(&output).into_owned()
    }
}

/// A port free on 127.0.0.1, and on ::1 as well if `both`.
fn free_port(both: bool) -> u16 {
    loop {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        if !both || TcpListener::bind((Ipv6Addr::LOCALHOST, port)).is_ok() {
            return port;
        }
    }
}

impl Drop for Guest {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
        let mut log = String::new();
        if thread::panicking()
            && self.serial.rewind().is_ok()
            && self.serial.read_to_string(&mut log).is_ok()
        {
            eprintln!("QEMU serial log for {}:\n{log}", self.addr);
        }
    }
}

fn serial_log() -> File {
    // Unlink the log immediately. Its last open file descriptor owns its lifetime.
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    loop {
        let name = format!(
            "nostros-qemu-{}-{}.log",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        let path = env::temp_dir().join(name);
        match OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
        {
            Ok(file) => {
                fs::remove_file(path).expect("unlink QEMU log");
                return file;
            }
            Err(err) if err.kind() == ErrorKind::AlreadyExists => continue,
            Err(err) => panic!("create QEMU log: {err}"),
        }
    }
}

#[test]
fn reboot_clears_history() {
    let note = fixture::event("before reboot");
    {
        let guest = Guest::boot();
        let mut ws = wire::connect(&guest);
        wire::publish(&mut ws, &note, Some(true));
        assert_eq!(wire::subscribe(&mut ws, "before", &["{}"]), [note]);
    }
    let rebooted = Guest::boot();
    let mut ws = wire::connect(&rebooted);
    assert!(wire::subscribe(&mut ws, "after", &["{}"]).is_empty());
}

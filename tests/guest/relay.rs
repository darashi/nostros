extern crate alloc;

// The signer in `fixture` uses SHA-256 and checks its signatures, but not SHA-1.
#[allow(dead_code, unused_imports)]
#[path = "../../src/crypto/mod.rs"]
mod crypto;
mod events;
mod fixture;
#[path = "../../src/json.rs"]
mod json;
mod live;
mod pool;
mod wire;

use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Seek};
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::os::unix::fs::OpenOptionsExt;
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

struct Guest {
    addr: SocketAddr,
    process: Child,
    serial: File,
}

impl Guest {
    fn boot() -> Self {
        // Keep concurrent tests from picking the same port before QEMU binds it.
        static STARTING: Mutex<()> = Mutex::new(());
        let _starting = STARTING.lock().unwrap_or_else(|poison| poison.into_inner());
        let addr = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .unwrap()
            .local_addr()
            .unwrap();
        let runner =
            env::var_os("NOSTROS_RUNNER").expect("run the guest tests with nix flake check");
        let serial = serial_log();
        let process = Command::new(runner)
            .env("PORT", addr.port().to_string())
            .stdin(Stdio::null())
            .stdout(serial.try_clone().unwrap())
            .stderr(serial.try_clone().unwrap())
            .spawn()
            .expect("start QEMU");
        let mut guest = Self {
            addr,
            process,
            serial,
        };
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if let Some(status) = guest.process.try_wait().unwrap() {
                panic!("QEMU exited during startup: {status}");
            }
            if matches!(wire::request(addr, "GET", "/", &[]), Ok((200, body)) if body == b"Hello, world!\n")
            {
                return guest;
            }
            assert!(
                Instant::now() < deadline,
                "guest did not become ready on {addr}"
            );
            thread::sleep(Duration::from_millis(100));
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

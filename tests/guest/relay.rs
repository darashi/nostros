mod events;
mod live;
mod wire;

use std::env;
use std::fs;
use std::net::{Ipv4Addr, SocketAddr, TcpListener};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nostr::{Keys, Kind, Tag, Timestamp, UnsignedEvent};
use serde_json::{Value, json};
use tempfile::NamedTempFile;

struct Guest {
    addr: SocketAddr,
    process: Child,
    serial: NamedTempFile,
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
        let serial = NamedTempFile::new().expect("create QEMU log");
        let process = Command::new(runner)
            .env("PORT", addr.port().to_string())
            .stdin(Stdio::null())
            .stdout(serial.as_file().try_clone().unwrap())
            .stderr(serial.as_file().try_clone().unwrap())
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

    fn url(&self) -> String {
        format!("ws://{}/", self.addr)
    }
}

impl Drop for Guest {
    fn drop(&mut self) {
        let _ = self.process.kill();
        let _ = self.process.wait();
        if thread::panicking()
            && let Ok(log) = fs::read_to_string(self.serial.path())
        {
            eprintln!("QEMU serial log for {}:\n{log}", self.addr);
        }
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn event(keys: &Keys, content: &str, kind: u16, tags: Value, created_at: u64) -> Value {
    let tags: Vec<Tag> = serde_json::from_value(tags).unwrap();
    let unsigned = UnsignedEvent::new(
        keys.public_key(),
        Timestamp::from_secs(created_at),
        Kind::from(kind),
        tags,
        content,
    );
    serde_json::to_value(unsigned.sign_with_keys(keys).unwrap()).unwrap()
}

#[test]
fn reboot_clears_history() {
    let note = event(&Keys::generate(), "before reboot", 1, json!([]), now());
    {
        let guest = Guest::boot();
        let mut ws = wire::connect(&guest);
        wire::publish(&mut ws, &note, Some(true));
        assert_eq!(wire::subscribe(&mut ws, "before", &[json!({})]), [note]);
    }
    let rebooted = Guest::boot();
    let mut ws = wire::connect(&rebooted);
    assert!(wire::subscribe(&mut ws, "after", &[json!({})]).is_empty());
}

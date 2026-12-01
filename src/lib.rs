#![cfg_attr(not(test), no_std)]

extern crate alloc;

mod connection;
mod crypto;
mod heap;
mod ipv6;
mod json;
mod net;
mod protocol;
mod relay;
#[cfg(not(test))]
mod server;
mod sync;
mod websocket;

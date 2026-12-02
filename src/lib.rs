#![cfg_attr(not(test), no_std)]

extern crate alloc;

mod connection;
mod crypto;
mod heap;
mod ipv6;
mod json;
#[cfg(not(test))]
mod kernel;
mod net;
mod protocol;
mod relay;
#[cfg(not(test))]
mod server;
mod sync;
mod websocket;

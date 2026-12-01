#![cfg_attr(not(test), no_std)]

extern crate alloc;

mod crypto;
mod heap;
mod json;
mod protocol;
mod relay;
#[cfg(not(test))]
mod server;
#[cfg(not(test))]
mod session;
mod sync;
mod websocket;

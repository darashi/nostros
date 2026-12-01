# nostros

nostros is an in-memory Nostr relay. It accepts NIP-01 messages over WebSocket at `/` and verifies each event's canonical SHA-256 ID and BIP-340 signature before accepting it. The Rust server links directly into Unikraft and uses lwIP for networking. [NIP-01 revision implemented](https://github.com/nostr-protocol/nips/blob/bec0fc89e75645e77a06d145598246efca844457/01.md)

## Run

On x86_64 Linux with Nix flakes enabled, run the following command from the repository root.

```sh
nix run
```

QEMU starts with 256 MiB of RAM and forwards the host's loopback port 8080 to guest TCP port 80. Clients connect to `ws://127.0.0.1:8080/`. Set `PORT` to use another host port. A plain HTTP GET on the same path returns `Hello, world!` and a newline for health checks.

With the Nostr CLI `nak` installed, publish a signed note and read it back from a second terminal.

```sh
relay=ws://127.0.0.1:8080/
nak event -k 1 -c 'Hello from nostros' "$relay"
nak req -k 1 -l 1 "$relay"
```

A client can also send `["REQ","live",{"kinds":[1],"limit":0}]` on an open WebSocket. The relay sends `["EOSE","live"]` immediately and streams matching events as they arrive. Send `["CLOSE","live"]` to stop the subscription. Subscription IDs belong to their connection.

## Retention and delivery

All state lives in the running guest. A guest restart clears events, indexes and subscriptions. An `OK` with `true` acknowledges in-memory acceptance. Allow clients to reconnect and resubscribe after a restart.

Regular events remain available within the retention window. Replaceable events retain the newest event for each author and kind. Addressable events also use the first `d` tag value as part of the key. Equal timestamps favor the lexicographically smaller ID. Ephemeral events go directly to current subscribers. The relay remembers the most recent 1024 ephemeral IDs to suppress retransmissions.

When a count or memory limit is reached, a newer event can displace the oldest retained events. Events still awaiting delivery count toward the memory budget. If the incoming event cannot fit, the publisher receives a negative `OK` and the existing history is preserved. To keep that window usable, the relay rejects events dated more than 15 minutes ahead of the guest's UTC clock.

Each history query walks events from newest to oldest, applies each filter's own limit and sends each matching event once per subscription. `EOSE` separates that history from live events. Reusing a subscription ID replaces its filters. Clients should inspect the success flag and reason on `OK`, and handle `CLOSED` when a subscription is refused.

## Operating limits

| Resource | Limit |
| --- | --- |
| WebSocket sessions | 32 per instance |
| Incoming WebSocket message | 64 KiB of UTF-8 JSON text |
| Commands per connection | 20 per second with a burst of 40 |
| Subscriptions | 16 per connection |
| Filters | 8 per request, 16 KiB per request, 256 list entries per filter |
| Resident filters | 128 KiB per connection |
| Event tags | 256 tags, 1024 strings across tags |
| Retained events | 4096 events and a 16 MiB budget including estimated index costs and pinned events |
| Outgoing queue | 512 messages and 2 MiB per connection |

A single initial query returns up to 479 events when the delivery queue is empty. The relay reserves room for `EOSE` and live traffic. Clients fetching older history can narrow the time range or use more selective filters. If a live reader exhausts its outgoing queue, the relay closes that connection so the client can resubscribe and request missed history.

A worker owns each socket. Socket writes have a three-second timeout, and the server checks idle peers with WebSocket pings. To serve `wss://`, terminate TLS at a reverse proxy and forward WebSocket upgrades to the guest's `/`. Configure the proxy to allow long-lived connections and preserve text frames.

## Build and test

`nix build` writes the bootable kernel to `result/nostros_qemu-x86_64`. Press Ctrl+C in the QEMU terminal to stop a running guest.

The relay and its tests have no external Cargo dependencies. The kernel uses Rust's `core` and `alloc`. The guest test client runs on the host and uses `std`. The flake supplies the Rust toolchain, Unikraft, lwIP and QEMU.

Run `nix flake check` for the full suite, or `nix develop -c cargo test --frozen --release --lib` for the unit tests alone. The unit tests include the BIP-340 verification vectors. The integration tests in `tests/guest` boot a fresh kernel per test and connect over TCP. They replay events signed with rust-nostr and check publishing, history queries, live delivery, connection limits and loss of history after a restart.

# nostros: An OS that relays Nostr

nostros is an in-memory Nostr relay. It accepts NIP-01 messages over WebSocket at `/` and verifies each event's canonical SHA-256 ID and BIP-340 signature before accepting it. The Rust server and [lwIP](https://github.com/lwip-tcpip/lwip) run in one event loop over virtio-net on a small x86_64 kernel of its own. [NIP-01 revision implemented](https://github.com/nostr-protocol/nips/blob/bec0fc89e75645e77a06d145598246efca844457/01.md)

> [!WARNING]
> nostros is a proof of concept and is not intended for production use.

## Run

On x86_64 Linux with Nix flakes enabled, configure Git with read access to the [nostrwire repository](https://github.com/darashi/nostrwire), then run the following command from the repository root.

```sh
nix run
```

QEMU starts with 256 MiB of RAM, serves a DHCP lease from its user-mode network and forwards the host's loopback port 8080 to guest TCP port 80. Clients connect to `ws://127.0.0.1:8080/`. Set `PORT` to use another host port. A plain HTTP GET on the same path returns `Please use a Nostr client to connect.` and a newline, which also serves health checks. QEMU's user-mode network cannot forward ports over IPv6, so set `NET=passt` to run the guest behind [passt](https://passt.top/) instead. It advertises the prefix fd00::/64 and forwards the same port on `[::1]` as well, so clients can also connect to `ws://[::1]:8080/`.

## Networking

The relay listens on port 80 over IPv4 and IPv6 alike. The guest configures its IPv4 address, netmask and default gateway over DHCP, so the network must offer DHCP. It uses the lease as soon as the server acknowledges it, without probing for another host on the address. For IPv6 it takes a link-local address from its MAC address and sends router solicitations. A router advertisement of a /64 prefix with the autonomous flag gives the guest a global address made of that prefix and the modified EUI-64 identifier of its MAC address, and the advertising router becomes its default gateway. For example, MAC address 52:54:00:12:34:56 and prefix 2001:db8:1:2::/64 give 2001:db8:1:2:5054:ff:fe12:3456. The guest keeps one autoconfigured address and one default router. When a router withdraws the prefix, lwIP deprecates the address and keeps it valid for the shorter of its remaining lifetime and two hours, following [RFC 4862 §5.5.3](https://www.rfc-editor.org/rfc/rfc4862#section-5.5.3). It performs no duplicate address detection and has no DHCPv6 client.

Where the network sends no router advertisements, or expects an address that the advertised prefix does not produce, the kernel parameter `nostros.ipv6=<address>/<prefix>,<gateway>` sets the IPv6 address and default gateway and turns router discovery off. The gateway must be link-local or inside the prefix. DHCP still configures IPv4. Pass the parameter after `--` when running in QEMU:

```sh
NET=passt GUEST_IPV6=2001:db8::10 nix run . -- -append 'nostros.ipv6=2001:db8::10/64,fe80::1'
```

`GUEST_IPV6` tells passt which guest address to forward `[::1]` to, and passt routes from fe80::1. The console shows each address as it is configured, and IPv6 addresses again when they expire. An invalid parameter is reported on the console, and router discovery runs instead.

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

Each history query walks events from newest to oldest, applies each filter's own limit and sends each matching event once per subscription. The history is what the relay held when the request arrived. An event replaced or displaced before the walk reaches it is skipped, and an event accepted after the request is sent live instead, possibly before `EOSE`. `EOSE` marks the end of that history. Reusing a subscription ID replaces its filters. Clients should inspect the success flag and reason on `OK`, and handle `CLOSED` when a subscription is refused.

## Operating limits

The protocol limits follow public strfry relays and strfry's defaults.

| Resource | Limit |
| --- | --- |
| TCP connections and WebSocket sessions | Limited by available guest memory |
| Incoming WebSocket message | 256 KiB of UTF-8 JSON text |
| EVENT message | 64 KiB of UTF-8 JSON, including the command and whitespace |
| Subscriptions | 50 per connection |
| Filters | 200 per request |
| Resident filters | 1 MiB per connection |
| History per filter | 500 newest matching events; a larger `limit` is lowered to 500 |
| Event tags | 2000 tags; a single-letter tag's value up to 1024 bytes |
| Retained events | 4096 events and a 16 MiB budget including estimated index costs and pinned events |
| Outgoing queue | 512 messages and 2 MiB per connection |

History enters the outgoing queue a page at a time as the client reads, so a long replay holds only a queue's worth of events awaiting delivery. Each query returns every matching retained event up to each filter's `limit`, however many other queries on the connection are still replaying; those queries take turns at the room in the queue. A filter without `limit` returns at most the 500 newest matching retained events, and a larger `limit` is lowered to 500, as strfry does with its default `maxFilterLimit`. A request with several filters can return more, since each filter has its own cap and each event is sent once. The relay keeps 32 messages and 128 KiB of the queue free for live traffic. If a live reader exhausts its outgoing queue, the relay closes that connection so the client can resubscribe and request missed history.

One lwIP listener serves port 80 over both IP families. Its accept callback hands each new connection to the relay. lwIP allocates TCP connection state and segment descriptors from the network heap as needed. The relay allocates WebSocket session state from its Rust heap when a client upgrades. At boot, the Rust heap takes the largest size that fits in one contiguous range of free memory and leaves an eighth of free memory outside it: 96 MiB with 128 MiB of RAM, 192 MiB with 256 MiB and 768 MiB with 1 GiB. The kernel maps only the first 4 GiB, so memory above it goes unused. The network heap then takes the largest contiguous range left, and the Rust heap shrinks if that would give the network heap less than 8 MiB. UEFI firmware splits free memory into more ranges than a BIOS does, so with 128 MiB of RAM in QEMU the network heap gets 12 MiB under OVMF and 20 MiB under SeaBIOS. Capacity depends on the subscriptions and data queued for each client. If the Rust heap has no free contiguous 16 MiB block for processing messages, the relay stops admitting connections and can close clients that need to process input or deliver queued replies. It resumes accepting connections once enough memory is free.

The console prints a status line every minute. It reports the uptime, open TCP connections, WebSocket sessions and subscriptions, the retained events and their share of the 16 MiB budget, events accepted and rejected since boot, and Rust heap use. The line ends with `low on memory` while the relay is refusing new connections.

Each slow reader can hold its outgoing queue, one refill of up to 16 KiB plus one message taken from it, and up to 64 KiB of data in the TCP send queue. The relay keeps reading a connection's input while its replies wait, so a slow reader can still answer pings and send `CLOSE`, which drops the replies queued for that subscription. Waiting pings and pongs add at most one frame each, and replies to commands sent meanwhile join the outgoing queue and its limits. Each pass of the event loop handles at most 16 messages per connection, so one busy client cannot hold up the others. The server pings each session every 60 seconds and closes it when no pong arrives within the next 60 seconds. A ping is sent after the current refill, behind the send buffer, so a reader that cannot take that much within 60 seconds is closed as well. Once the relay has closed a connection, its remaining output gets 10 seconds to drain before the socket is reset, so a client that stops reading loses its session within about two minutes and ten seconds. To serve `wss://`, terminate TLS at a reverse proxy and forward WebSocket upgrades to the guest's `/`. Configure the proxy to allow long-lived connections and preserve text frames.

## Build and test

`nix build` writes the bootable kernel to `result/nostros`. Press Ctrl+C in the QEMU terminal to stop a running guest.

The kernel uses Rust's `core` and `alloc` and links lwIP's C implementation. It runs on one CPU. A Multiboot loader starts it in `src/kernel/boot.rs`, which switches to long mode and maps the first 4 GiB of physical memory one to one. The kernel reads its monotonic clock from the KVM clock when the hypervisor offers one, and otherwise from the TSC, which it measures against the PIT at boot. Either keeps counting while the guest is stopped. The PIT only wakes the CPU every millisecond. The kernel takes the wall time from the CMOS real-time clock and reads it again each second to correct for drift. It drives one legacy virtio-net PCI device. Its console is the first serial port, mirrored on the VGA text screen when the ISO boots under BIOS, where Limine leaves text mode. Under UEFI and with QEMU's `-kernel` the console is serial-only. To build it outside Nix, unpack lwIP 2.2.1, apply the patches in `patches/` from lwIP's top directory with `patch -p1`, as `flake.nix` does, and run `make LWIPDIR=<lwIP>/src`. The guest test client runs on the host and uses `std`. The kernel uses [nostrwire](https://github.com/darashi/nostrwire) to decode and verify events, match filters, negotiate WebSocket upgrades and encode replies. The guest test client signs fixtures with libsecp256k1. The flake supplies the Rust toolchain, lwIP and QEMU.

Run `nix flake check` for the full suite, or `nix develop -c cargo test --locked --release --lib` for the unit tests alone. The Rust unit tests cover signed event validation, protocol handling and connection state transitions. The integration tests in `tests/guest` boot a fresh kernel per test and connect over TCP. The passt tests publish and read back events at both an autoconfigured and a static IPv6 address. They also hold 128 HTTP connections open across IPv4 and IPv6, check responses after clients close their write side, and verify live delivery to 512 simultaneous WebSocket subscribers while the HTTP endpoint remains available. They replay events signed with rust-nostr, sign larger events with a fixed test key, and check publishing, history queries including concurrent ones, live delivery, back-to-back HTTP requests, slow readers, closing a subscriber whose outgoing queue overflows and loss of history after a restart.

To measure event verification, JSON parsing and encoding, and WebSocket decoding on the host, run the release benchmark. It reports the median of five timed batches in nanoseconds per operation.

```sh
nix develop -c cargo test --locked --release --lib relay_paths_benchmark -- --ignored --nocapture
```

## Boot from an ISO

`nix build .#iso` writes a live ISO to `result/nostros.iso`. Limine boots the kernel from it under BIOS or UEFI, and `nix flake check` boots it from a virtual CD-ROM both ways and checks the HTTP response. The boot menu has no timeout, so a kernel parameter has to be built into the ISO. This writes an ISO with a static IPv6 address to `result/nostros.iso`, and `nix flake check` boots one built this way and reaches it over IPv6:

```sh
nix build --impure --expr '(builtins.getFlake (toString ./.)).lib.isoWith "nostros.ipv6=2001:db8::10/64,fe80::1"'
```

A VPS that starts custom images from an ISO can run it directly if the virtual machine provides:

- an x86_64 KVM guest with at least 128 MiB of RAM (256 MiB is tested), of which the relay heap takes about three quarters;
- a VirtIO PCI network adapter with the legacy interface, as QEMU's default transitional device offers;
- an IPv4 address over DHCP, since the guest has no static IPv4 configuration;
- for IPv6, router advertisements of a /64 prefix with the autonomous flag, or an address and gateway built into the ISO with `nostros.ipv6=`.

Keep the ISO attached across reboots. The relay listens on port 80 of each address and prints them on the serial console and the screen, so a VPS's web console shows them too.

# nostros: An OS that relays Nostr

nostros is a Nostr relay that boots as its own operating system. The Rust relay, the [lwIP](https://github.com/lwip-tcpip/lwip) TCP/IP stack and a small x86_64 kernel share a single bootable image. Run it in QEMU or [boot a virtual machine directly from the ISO](#boot-from-an-iso).

> [!WARNING]
> nostros is a proof of concept and is not intended for production use. It stores events in memory. Restarting the relay clears all events.

## Quick start

You need x86_64 Linux and Nix with flakes enabled. From the repository root, start the relay in QEMU.

```sh
nix run
```

Once the console shows an IPv4 address, connect your Nostr client to `ws://127.0.0.1:8080/`. To try it with [nak](https://github.com/fiatjaf/nak), open a second terminal and publish a note, then read it back.

```sh
relay=ws://127.0.0.1:8080/
nak event -k 1 -c 'Hello from nostros' "$relay"
nak req -k 1 -l 1 "$relay"
```

The last command should print the signed event containing `Hello from nostros`. Press Ctrl+C in the first terminal to stop QEMU.

Use `PORT=8081 nix run` to change the host port or `NET=passt nix run` to also accept connections at `ws://[::1]:8080/`.

## Relay features and limits

nostros supports [NIP-01](https://github.com/nostr-protocol/nips/blob/bec0fc89e75645e77a06d145598246efca844457/01.md) over WebSocket. Clients can publish events (`EVENT`), query history and subscribe to live events (`REQ`), and end subscriptions (`CLOSE`). [nostrwire](https://github.com/darashi/nostrwire) handles the HTTP upgrade, WebSocket frames and Nostr messages, including event ID and signature verification.

| Resource | Limit |
| --- | --- |
| Retained events | 4,096 events within a 16 MiB budget |
| `EVENT` message | 64 KiB |
| Subscriptions | 50 per connection |
| History | 500 most recent matches per filter |

Newer events can displace older ones when the store fills up. Ephemeral events go only to live subscribers.

The relay serves plain WebSocket on port 80 at `/`. For `wss://`, terminate TLS at a reverse proxy.

## Boot from an ISO

```sh
nix build .#iso
```

Attach `result/nostros.iso` to an x86_64 KVM virtual machine with at least 128 MiB of RAM and a VirtIO network adapter with legacy support. Boot from the ISO using BIOS or UEFI and keep it attached for subsequent boots.

The guest uses DHCP for IPv4 and router advertisements with an autonomous /64 prefix for IPv6. Check the serial console for the assigned addresses.

<details>
<summary>Build an ISO with a static IPv6 address</summary>

Replace the example address, prefix length and gateway with your network settings. The gateway must be link-local or within the prefix.

```sh
nix build --impure --expr '
  (builtins.getFlake "git+file://${toString ./.}").lib.isoWith
    "nostros.ipv6=2001:db8::10/64,fe80::1"
'
```

</details>

## Development

| Task | Command |
| --- | --- |
| Build the kernel at `result/nostros` | `nix build` |
| Run unit tests | `nix develop -c cargo test --locked --release --lib` |
| Run the full suite, including QEMU tests | `nix flake check` |

## License

nostros is released under the [MIT License](LICENSE).

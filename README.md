# nostros

nostros is a Rust HTTP server that returns `Hello, world!` at `/`. Cargo builds the server as a `no_std` static library for `x86_64-unknown-none`. Unikraft links it directly into the kernel and provides TCP/IP through lwIP.

## Run

On x86_64 Linux with Nix flakes enabled, run the following command from the repository root.

```sh
nix run
```

QEMU forwards port 8080 on the host's loopback interface to port 80 in the guest. Open `http://127.0.0.1:8080/` in a browser or send a request from a second terminal.

```console
$ curl -i http://127.0.0.1:8080/
HTTP/1.1 200 OK
Content-Type: text/plain; charset=utf-8
Content-Length: 14
Connection: close

Hello, world!
```

Use `PORT=9090 nix run` to choose a different host port. Press Ctrl+C in the QEMU terminal to stop the server.

To build the kernel image on its own, run `nix build`. The image is available at `result/nostros_qemu-x86_64`.

Run `nix flake check` to boot the kernel in QEMU and verify the HTTP response from the host.

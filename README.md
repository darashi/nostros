# nostros

nostros serves HTTP and WebSocket connections at `/`. An HTTP GET returns `Hello, world!` followed by a newline. A WebSocket client receives the same greeting as a text message on connection. The server then echoes text and binary messages up to 4096 bytes each.

Cargo builds the server as a `no_std` static library for `x86_64-unknown-none`. Unikraft links it directly into the kernel and provides TCP/IP through lwIP.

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

To try WebSocket from the browser console on the server's HTTP page, run the following snippet. It prints the greeting and the echoed message.

```js
const ws = new WebSocket(`ws://${location.host}/`);
ws.onmessage = ({ data }) => console.log(data);
ws.onopen = () => ws.send("Hello from the browser!");
```

To build the kernel image on its own, run `nix build`. The image is available at `result/nostros_qemu-x86_64`.

Run `nix flake check` to boot the kernel in QEMU and test HTTP requests and WebSocket connections from the host.

# nostros

This example links a Rust static library directly into a Unikraft kernel. Cargo builds the library for `x86_64-unknown-none`. At boot, Unikraft calls the Rust `main` function, which writes `Hello, world!` to the serial console.

## Run

On x86_64 Linux with Nix flakes enabled, run the following command from the repository root.

```sh
nix run
```

On the first run, Nix fetches Unikraft, Rust, and QEMU. It then builds the kernel and boots it in QEMU. The guest prints the following line and shuts down.

```text
Hello, world!
```

To build the kernel image on its own, run `nix build`. The image is available at `result/nostros_qemu-x86_64`.

Run `nix flake check` to boot the kernel in QEMU and verify the serial output.

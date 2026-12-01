{
  description = "An in-memory NIP-01 Nostr relay on Unikraft";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.11";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
    unikraft = {
      url = "github:unikraft/unikraft/RELEASE-0.21.0";
      flake = false;
    };
  };

  outputs = { self, nixpkgs, rust-overlay, unikraft }:
    let
      system = "x86_64-linux";
      pkgs = import nixpkgs { inherit system; overlays = [ rust-overlay.overlays.default ]; };
      rust = pkgs.rust-bin.stable.latest.minimal.override {
        targets = [ "x86_64-unknown-none" ];
        extensions = [ "rustfmt" "clippy" ];
      };
      # Upstream lwIP 2.2.1 (STABLE-2_2_1_RELEASE).
      lwipArchive = pkgs.fetchurl {
        url = "https://codeload.github.com/lwip-tcpip/lwip/tar.gz/77dcd25a72509eb83f72b033d219b1d40cd8eb95";
        hash = "sha256-haCevmjCYNSHboACIFiOWgtiQmbJlMwl2peCEMKBPxQ=";
      };
      kernel = pkgs.stdenv.mkDerivation {
        pname = "nostros";
        version = "0.1.0";
        src = unikraft;
        patches = [ ./patches/unikraft-pic-cascade.patch ];
        nativeBuildInputs = with pkgs; [ rust bison flex inetutils perl python3 unzip wget which ];
        # Unikraft 0.21 uses pre-C23 declarations for its constructor table.
        UK_CFLAGS = "-std=gnu17";
        UK_ASFLAGS = "-Wa,--noexecstack";
        hardeningDisable = [ "all" ];
        # Unikraft has already stripped and wrapped the kernel for Multiboot.
        dontFixup = true;
        postPatch = ''
          mkdir lwip
          tar -xzf ${lwipArchive} -C lwip --strip-components=1
          patchShebangs support
        '';
        buildPhase = ''
          runHook preBuild
          flags=(A=${self} N=nostros "O=$PWD/build" "C=$PWD/.config" "LWIPDIR=$PWD/lwip/src")
          cargo test --manifest-path ${self}/Cargo.toml --frozen --release --lib --target-dir "$PWD/host-tests"
          make "''${flags[@]}" UK_DEFCONFIG=${./defconfig} defconfig
          make -j"$NIX_BUILD_CORES" "''${flags[@]}" all
          runHook postBuild
        '';
        installPhase = ''
          install -Dm644 build/nostros_qemu-x86_64 "$out/nostros_qemu-x86_64"
        '';
      };
      runner = pkgs.writeShellScriptBin "run-nostros" ''
        exec ${pkgs.qemu_kvm}/bin/qemu-system-x86_64 \
          -display none -serial stdio -monitor none -no-reboot \
          -m 256M -cpu max -device virtio-net-pci,netdev=net0,disable-modern=on \
          -netdev "user,id=net0,hostfwd=tcp:127.0.0.1:''${PORT:-8080}-:80" \
          -kernel ${kernel}/nostros_qemu-x86_64 "$@"
      '';
    in {
      packages.${system}.default = kernel;
      apps.${system}.default = {
        type = "app";
        program = "${runner}/bin/run-nostros";
        meta.description = "Boot nostros in QEMU";
      };
      checks.${system}.http = pkgs.stdenv.mkDerivation {
        name = "nostros-relay-tests";
        src = self;
        nativeBuildInputs = [ rust ];
        NOSTROS_RUNNER = "${runner}/bin/run-nostros";
        buildPhase = ''
          cargo test --manifest-path tests/guest/Cargo.toml --frozen --release --test relay -- --test-threads=2
        '';
        installPhase = ''touch "$out"'';
      };
      devShells.${system}.default = pkgs.mkShell { packages = [ rust ]; };
    };
}

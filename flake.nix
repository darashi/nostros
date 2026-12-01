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
    lwip-port = {
      url = "github:unikraft/lib-lwip/RELEASE-0.21.0";
      flake = false;
    };
  };

  outputs = { self, nixpkgs, rust-overlay, unikraft, lwip-port }:
    let
      system = "x86_64-linux";
      pkgs = import nixpkgs { inherit system; overlays = [ rust-overlay.overlays.default ]; };
      rust = pkgs.rust-bin.stable.latest.minimal.override {
        targets = [ "x86_64-unknown-none" ];
        extensions = [ "rustfmt" "clippy" ];
      };
      lwipRev = "bef26c44236a078d4352e76392ef16f019bea501";
      lwipArchive = pkgs.fetchurl {
        url = "https://codeload.github.com/unikraft/fork-lwip/zip/${lwipRev}";
        hash = "sha256-Dn3ozYHSkZS261h5aNEbnTD3TwIwNR5jpBeKcs0wfKw=";
      };
      kernel = pkgs.stdenv.mkDerivation {
        pname = "nostros";
        version = "0.1.0";
        src = unikraft;
        patches = [ ./patches/unikraft-pic-cascade.patch ];
        cargoDeps = pkgs.rustPlatform.importCargoLock { lockFile = ./Cargo.lock; };
        nativeBuildInputs = with pkgs; [ rust rustPlatform.cargoSetupHook bison flex inetutils perl python3 unzip wget which ];
        # Unikraft 0.21 uses pre-C23 declarations for its constructor table.
        UK_CFLAGS = "-std=gnu17";
        UK_ASFLAGS = "-Wa,--noexecstack";
        hardeningDisable = [ "all" ];
        # Unikraft has already stripped and wrapped the kernel for Multiboot.
        dontFixup = true;
        postPatch = ''
          ln -s ${./Cargo.lock} Cargo.lock
          patchShebangs support
        '';
        buildPhase = ''
          runHook preBuild
          # Supply the archive locally so the port applies its patches offline.
          mkdir -p build/liblwip
          ln -s ${lwipArchive} build/liblwip/UNIKRAFT-2_1_x.zip
          flags=(A=${self} L=${lwip-port} N=nostros "O=$PWD/build" "C=$PWD/.config"
                 LIBLWIP_ZIPNAME=fork-lwip-${lwipRev})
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
      checks.${system}.http = pkgs.runCommand "nostros-http" {
        nativeBuildInputs = [ pkgs.curl pkgs.nak (pkgs.python3.withPackages (ps: [ ps.websockets ps.coincurve ])) ];
      } ''
        export PORT=18080
        url="http://127.0.0.1:$PORT"
        boot_guest() {
          ${runner}/bin/run-nostros > serial.log 2>&1 &
          guest=$!
          curl -fsS --retry 15 --retry-all-errors --retry-delay 1 --retry-max-time 30 \
            --max-time 3 "$url/" -o body || { cat serial.log; exit 1; }
        }
        stop_guest() {
          kill "$guest" 2>/dev/null || true
          wait "$guest" || true
        }
        trap stop_guest EXIT
        boot_guest
        printf 'Hello, world!\n' | cmp - body
        test "$(curl -sS --max-time 3 -o /dev/null -w '%{http_code}' "$url/missing")" = 404
        python ${./tests/websocket.py} || { cat serial.log; exit 1; }
        stop_guest
        boot_guest
        python ${./tests/websocket.py} --empty || { cat serial.log; exit 1; }
        touch "$out"
      '';
      devShells.${system}.default = pkgs.mkShell { packages = [ rust ]; };
    };
}

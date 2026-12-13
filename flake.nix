{
  description = "An OS that relays Nostr";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.11";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs = { self, nixpkgs, rust-overlay }:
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
        src = self;
        cargoDeps = pkgs.rustPlatform.importCargoLock {
          lockFile = ./Cargo.lock;
          # Fetch the locked revision with the invoking user's Git credentials.
          allowBuiltinFetchGit = true;
        };
        nativeBuildInputs = [ rust pkgs.rustPlatform.cargoSetupHook ];
        hardeningDisable = [ "all" ];
        # The Makefile has already stripped the kernel and converted it for Multiboot.
        dontFixup = true;
        postPatch = ''
          mkdir lwip
          tar -xzf ${lwipArchive} -C lwip --strip-components=1
          patch -d lwip -p1 < ${./patches/lwip-nd6-unicast-prefix.patch}
          patch -d lwip -p1 < ${./patches/lwip-nd6-static-neighbor-source.patch}
          patch -d lwip -p1 < ${./patches/lwip-tcp-heap.patch}
        '';
        buildPhase = ''
          runHook preBuild
          cargo test --frozen --release --lib --target-dir "$PWD/host-tests"
          make -j"$NIX_BUILD_CORES" LWIPDIR="$PWD/lwip/src"
          runHook postBuild
        '';
        installPhase = ''
          install -Dm644 build/nostros "$out/nostros"
        '';
      };
      limine = pkgs.limine.override { buildCDs = true; };
      # Limine boots the Multiboot kernel from a hybrid ISO under BIOS or UEFI, for VPS providers
      # that start custom images from an ISO. The menu has no timeout, so a kernel command line
      # such as nostros.ipv6=... has to be built in.
      isoWith = cmdline: pkgs.runCommand "nostros-live-iso" {
        nativeBuildInputs = [ pkgs.libisoburn ];
        inherit cmdline;
      } ''
        mkdir -p image/boot "$out"
        cp ${kernel}/nostros image/boot/nostros
        cp ${limine}/share/limine/limine-{bios.sys,bios-cd.bin,uefi-cd.bin} image/boot/
        cat > image/boot/limine.conf <<'EOF'
        timeout: 0
        /nostros
            protocol: multiboot1
            path: boot():/boot/nostros
        EOF
        if [ -n "$cmdline" ]; then
          printf '    cmdline: %s\n' "$cmdline" >> image/boot/limine.conf
        fi
        xorriso -as mkisofs -R -J -b boot/limine-bios-cd.bin \
          -no-emul-boot -boot-load-size 4 -boot-info-table \
          --efi-boot boot/limine-uefi-cd.bin -efi-boot-part --efi-boot-image \
          --protective-msdos-label -o "$out/nostros.iso" image
      '';
      iso = isoWith "";
      # QEMU's user network forwards host ports to the guest over IPv4 only. With NET=passt, passt
      # carries the guest's traffic instead: it hands out an IPv4 lease, advertises fd00::/64 and
      # forwards the same port on 127.0.0.1 and on ::1, the latter to GUEST_IPV6. That defaults to
      # the address the guest forms from the prefix and QEMU's default MAC address.
      qemu = bootArgs: pkgs.writeShellScriptBin "run-nostros" ''
        port=''${PORT:-8080}
        netdev="user,id=net0,hostfwd=tcp:127.0.0.1:$port-:80"
        if [ "''${NET:-user}" = passt ]; then
          socket=$(mktemp -d)/passt.sock
          ${pkgs.passt}/bin/passt --one-off --foreground --quiet --socket "$socket" \
            --address fd00::5054:ff:fe12:3456 --tcp-ports "127.0.0.1/$port:80" \
            --tcp-ports "::1/$port:[''${GUEST_IPV6:-fd00::5054:ff:fe12:3456}]/80" &
          until [ -S "$socket" ]; do
            kill -0 $! 2>/dev/null || exit 1
            sleep 0.05
          done
          netdev="stream,id=net0,server=off,addr.type=unix,addr.path=$socket"
        fi
        exec ${pkgs.qemu_kvm}/bin/qemu-system-x86_64 \
          -display none -serial stdio -monitor none -no-reboot \
          -m 256M -cpu max -device virtio-net-pci,netdev=net0,disable-modern=on \
          -netdev "$netdev" ${bootArgs} "$@"
      '';
      runner = qemu "-kernel ${kernel}/nostros";
      # Boot the ISO from a virtual CD-ROM and check the HTTP response.
      isoRunner = qemu "-boot order=d -cdrom ${iso}/nostros.iso";
      # host is the loopback address to reach the guest on, and env sets up the runner for it.
      isoHttp = name: port: vm: host: env: pkgs.runCommand name { nativeBuildInputs = [ pkgs.curl ]; } ''
        export PORT=${port} ${env}
        ${vm}/bin/run-nostros > serial.log 2>&1 &
        guest=$!
        trap 'kill "$guest" 2>/dev/null || true; wait "$guest" || true' EXIT
        url="http://${host}:$PORT"
        curl -g -fsS --retry 15 --retry-all-errors --retry-delay 1 --retry-max-time 30 \
          --max-time 3 "$url/" -o body || { cat serial.log; exit 1; }
        printf 'Please use a Nostr client to connect.\n' | cmp - body
        test "$(curl -g -sS --max-time 3 -o /dev/null -w '%{http_code}' "$url/missing")" = 404
        touch "$out"
      '';
    in {
      # nix build --impure --expr '(builtins.getFlake (toString ./.)).lib.isoWith "nostros.ipv6=..."'
      lib = { inherit isoWith; };
      packages.${system} = {
        default = kernel;
        inherit iso;
      };
      apps.${system}.default = {
        type = "app";
        program = "${runner}/bin/run-nostros";
        meta.description = "Boot nostros in QEMU";
      };
      checks.${system} = {
        iso-http = isoHttp "nostros-iso-http" "18081" isoRunner "127.0.0.1" "";
        # The kernel command line built into the ISO reaches the relay through Limine.
        iso-ipv6-http = isoHttp "nostros-iso-ipv6-http" "18083"
          (qemu "-boot order=d -cdrom ${isoWith "nostros.ipv6=fd00::1234/64,fe80::1"}/nostros.iso")
          "[::1]" "NET=passt GUEST_IPV6=fd00::1234";
        iso-uefi-http = isoHttp "nostros-iso-uefi-http" "18082"
          (qemu "-drive if=pflash,format=raw,readonly=on,file=${pkgs.OVMF.firmware} -boot order=d -cdrom ${iso}/nostros.iso")
          "127.0.0.1" "";
        http = pkgs.stdenv.mkDerivation {
          name = "nostros-relay-tests";
          src = self;
          cargoDeps = pkgs.rustPlatform.importCargoLock { lockFile = ./tests/guest/Cargo.lock; };
          cargoRoot = "tests/guest";
          nativeBuildInputs = [ rust pkgs.rustPlatform.cargoSetupHook ];
          NOSTROS_RUNNER = "${runner}/bin/run-nostros";
          buildPhase = ''
            cargo test --manifest-path tests/guest/Cargo.toml --frozen --release --test relay -- --test-threads=2
          '';
          installPhase = ''touch "$out"'';
        };
      };
      devShells.${system}.default = pkgs.mkShell {
        packages = [ rust ];
        hardeningDisable = [ "all" ];
      };
    };
}

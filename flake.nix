{
  description = "Rust Hello World linked with Unikraft";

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
      kernel = pkgs.stdenv.mkDerivation {
        pname = "nostros";
        version = "0.1.0";
        src = unikraft;
        nativeBuildInputs = with pkgs; [ rust bison flex inetutils perl python3 wget which ];
        # Unikraft 0.21 uses pre-C23 declarations for its constructor table.
        UK_CFLAGS = "-std=gnu17";
        UK_ASFLAGS = "-Wa,--noexecstack";
        hardeningDisable = [ "all" ];
        # Unikraft has already stripped and wrapped the kernel for Multiboot.
        dontFixup = true;
        postPatch = ''
          patchShebangs support
        '';
        buildPhase = ''
          runHook preBuild
          flags=(A=${self} N=nostros "O=$PWD/build" "C=$PWD/.config")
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
          -kernel ${kernel}/nostros_qemu-x86_64 "$@"
      '';
    in {
      packages.${system}.default = kernel;
      apps.${system}.default = {
        type = "app";
        program = "${runner}/bin/run-nostros";
        meta.description = "Boot nostros in QEMU";
      };
      checks.${system}.boot = pkgs.runCommand "nostros-boot" { } ''
        timeout 30 ${runner}/bin/run-nostros > serial.log
        printf 'Hello, world!\r\n' | cmp - serial.log
        touch "$out"
      '';
      devShells.${system}.default = pkgs.mkShell { packages = [ rust ]; };
    };
}

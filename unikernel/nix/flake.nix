# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
#
# Reproducible Nix flake for building native wasm64 unkernel unikernels and
# cross-compiling Nixpkgs package trees to `wasm64-unknown-linux-musl`.
{
  description = "Native wasm64 Linux unikernel Nixpkgs crossSystem tree for unkernel";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
  };

  outputs = { self, nixpkgs }:
    let
      systems = [ "x86_64-linux" "aarch64-linux" ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f system nixpkgs.legacyPackages.${system});
    in
    {
      overlays.default = import ./overlay.nix;

      lib = forAllSystems (system: pkgs: {
        # Construct a complete Nixpkgs cross-compilation package set targeting
        # wasm64-unknown-linux-musl (isStatic = true). Every package built from
        # this set links directly into Linux arch/wasm (vmlinux.o) as a runnable
        # wasm64 unikernel, or produces static .a libraries for downstream packages.
        mkUnikernelPkgs = {
          kitDir,
          wasmLd,
          clang ? null,
          llvmBin ? null,
          node ? null,
          extraOverlays ? [ ],
        }:
          import ./pkgs.nix {
            inherit nixpkgs kitDir wasmLd clang llvmBin node extraOverlays;
            localSystem = system;
          };

        # Simple direct C/C++/Zig/object builder wrapping `unikernel/tools/build.ts`.
        mkUnikernel = {
          name,
          src,
          sources ? [ "main.c" ],
          kitDir,
          wasmLd,
          clang ? "${pkgs.llvmPackages_22.clang-unwrapped}/bin/clang",
          zig ? "${pkgs.zig}/bin/zig",
          rootfs ? null,
          cmdline ? "console=hvc0 quiet",
          memoryMiB ? 64,
          net ? false,
          nostdlib ? false,
          wrapper ? "node",
          singleFile ? false,
          cflags ? [ ],
        }:
          let
            sourceArgs = builtins.concatStringsSep " " (map (s: ''"${s}"'') sources);
            cflagArgs = builtins.concatStringsSep " " (map (f: ''--cflag "${f}"'') cflags);
            rootfsArg = if rootfs != null then ''--rootfs "${rootfs}"'' else "";
            netArg = if net then "--net" else "";
            nostdlibArg = if nostdlib then "--nostdlib" else "";
            singleArg = if singleFile then "--single-file" else "";
            wrapperArg = if wrapper != "none" then ''--wrapper "${wrapper}"'' else "";
            nodePkg = pkgs.nodejs_26 or pkgs.nodejs_24;
          in
          pkgs.stdenvNoCC.mkDerivation {
            inherit name src;
            nativeBuildInputs = [ nodePkg ];
            dontConfigure = true;
            buildPhase = ''
              export CLANG="${clang}"
              export WASM_LD="${wasmLd}"
              export ZIG="${zig}"
              export KW_UNIKERNEL_OUT="${kitDir}"
              mkdir -p "$out"
              node ${../tools}/build.ts \
                ${sourceArgs} \
                --name "${name}" \
                --cmdline "${cmdline}" \
                --mem "${toString memoryMiB}" \
                ${rootfsArg} \
                ${netArg} \
                ${nostdlibArg} \
                ${cflagArgs} \
                ${wrapperArg} \
                ${singleArg} \
                -o "$out/${name}.wasm"
            '';
            installPhase = "true";
          };
      });
    };
}

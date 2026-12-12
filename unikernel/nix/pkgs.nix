# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
#
# Construct a full Nixpkgs `crossSystem` package set for wasm64-unknown-linux-musl
# (native wasm64 Linux unikernels, statically linked directly into arch/wasm).
#
# Usage:
#   pkgsUnikernel = import ./pkgs.nix {
#     inherit nixpkgs;
#     localSystem = "x86_64-linux";
#     kitDir = /path/to/vendor/build/unikernel;
#     wasmLd = /path/to/vendor/toolchain/bin/wasm-ld;
#   };
#   pkgsUnikernel.lua5_4
#   pkgsUnikernel.sqlite
#   pkgsUnikernel.jq
#   pkgsUnikernel.curl
{
  nixpkgs,
  localSystem ? builtins.currentSystem,
  kitDir,
  wasmLd,
  clang ? null,
  llvmBin ? null,
  node ? null,
  extraOverlays ? [ ],
}:
let
  targetPrefix = "wasm64-unknown-linux-musl-";

  mkToolchain = buildPackages:
    let
      llvmPkgs = buildPackages.llvmPackages_22;
      clangBin = if clang != null then toString clang else "${llvmPkgs.clang-unwrapped}/bin/clang";
      llvmToolsDir = if llvmBin != null then toString llvmBin else "${llvmPkgs.llvm}/bin";
      nodeBin = if node != null then toString node else "${buildPackages.nodejs_26 or buildPackages.nodejs_24}/bin/node";
      pkgConfigBin = "${buildPackages.pkg-config-unwrapped}/bin/pkg-config";
      driverSrc = ../toolchain/driver.mjs;
      toolsSrc = ../tools;
      kitStr = toString kitDir;
      wasmLdStr = toString wasmLd;

      # Self-contained copy of driver.mjs + tools/ inside the Nix store
      driverBundle = buildPackages.runCommand "wasm64-unkernel-driver" { } ''
        mkdir -p "$out/toolchain" "$out/tools"
        cp ${driverSrc} "$out/toolchain/driver.mjs"
        cp ${toolsSrc}/localize-wasm-obj.mjs "$out/tools/"
        cp ${toolsSrc}/build.ts "$out/tools/"
        cp ${toolsSrc}/standalone.ts "$out/tools/"
      '';

      mkShim = mode: ''
        cat > "$out/bin/${targetPrefix}${mode}" <<'EOF'
        #!${buildPackages.runtimeShell}
        export KW_UK_KIT="${kitStr}"
        export KW_UK_WASM_LD="${wasmLdStr}"
        export KW_UK_CLANG="${clangBin}"
        export KW_UK_LLVM_BIN="${llvmToolsDir}"
        export KW_UK_PKG_CONFIG="${pkgConfigBin}"
        exec "${nodeBin}" "${driverBundle}/toolchain/driver.mjs" "${mode}" "$@"
        EOF
        chmod +x "$out/bin/${targetPrefix}${mode}"
      '';

      bintools = buildPackages.runCommand "wasm64-unkernel-bintools" {
        passthru = {
          inherit targetPrefix;
          version = llvmPkgs.clang-unwrapped.version;
          isLLVM = true;
          isGNU = false;
          isCCTools = false;
          bintools = bintools;
          bintools_bin = bintools;
        };
      } ''
        mkdir -p "$out/bin" "$out/nix-support"
        ${mkShim "ld"}
        ${mkShim "ar"}
        ${mkShim "ranlib"}
        ${mkShim "nm"}
        ${mkShim "strip"}
        ${mkShim "objdump"}
        ${mkShim "readelf"}
        for t in ld ar ranlib nm strip objdump readelf; do
          ln -sf "${targetPrefix}$t" "$out/bin/$t"
        done
        cat > "$out/nix-support/setup-hook" <<'EOF'
        export LD="${targetPrefix}ld"
        export AR="${targetPrefix}ar"
        export RANLIB="${targetPrefix}ranlib"
        export NM="${targetPrefix}nm"
        export STRIP="${targetPrefix}strip"
        export OBJDUMP="${targetPrefix}objdump"
        export READELF="${targetPrefix}readelf"
        EOF
      '';

      cc = buildPackages.runCommand "wasm64-unkernel-cc" {
        passthru = {
          inherit bintools targetPrefix;
          version = llvmPkgs.clang-unwrapped.version;
          isClang = true;
          isGNU = false;
          cc = cc;
          lib = cc;
          libc = cc;
          libc_dev = cc;
          libgcc = null;
        };
      } ''
        mkdir -p "$out/bin" "$out/nix-support"
        ${mkShim "cc"}
        ${mkShim "c++"}
        ${mkShim "pkg-config"}
        ln -sf "${targetPrefix}cc" "$out/bin/${targetPrefix}clang"
        ln -sf "${targetPrefix}cc" "$out/bin/${targetPrefix}gcc"
        ln -sf "${targetPrefix}c++" "$out/bin/${targetPrefix}clang++"
        ln -sf "${targetPrefix}c++" "$out/bin/${targetPrefix}g++"
        for t in cc clang gcc c++ clang++ g++ pkg-config; do
          ln -sf "${targetPrefix}$t" "$out/bin/$t"
        done
        # Also expose bintools on PATH through cc so tools invoking $CC's dir find ar/ld/strip.
        for t in ld ar ranlib nm strip objdump readelf; do
          ln -sf "${bintools}/bin/${targetPrefix}$t" "$out/bin/${targetPrefix}$t"
          ln -sf "${bintools}/bin/$t" "$out/bin/$t"
        done
        cat > "$out/nix-support/setup-hook" <<'EOF'
        export CC="${targetPrefix}cc"
        export CXX="${targetPrefix}c++"
        export LD="${targetPrefix}ld"
        export AR="${targetPrefix}ar"
        export RANLIB="${targetPrefix}ranlib"
        export NM="${targetPrefix}nm"
        export STRIP="${targetPrefix}strip"
        export OBJDUMP="${targetPrefix}objdump"
        export READELF="${targetPrefix}readelf"
        export PKG_CONFIG="${targetPrefix}pkg-config"
        export CC_FOR_BUILD="${buildPackages.stdenv.cc}/bin/cc"
        export CXX_FOR_BUILD="${buildPackages.stdenv.cc}/bin/c++"
        export AR_FOR_BUILD="${buildPackages.stdenv.cc.bintools}/bin/ar"
        export LD_FOR_BUILD="${buildPackages.stdenv.cc.bintools}/bin/ld"
        export BUILD_CC="$CC_FOR_BUILD"
        export HOST_CC="$CC_FOR_BUILD"

        _unkernelDepHook() {
          if [ -d "$1/include" ]; then
            export NIX_CFLAGS_COMPILE="''${NIX_CFLAGS_COMPILE:-} -isystem $1/include"
          fi
          if [ -d "$1/lib" ]; then
            export NIX_LDFLAGS="''${NIX_LDFLAGS:-} -L$1/lib"
          fi
          if [ -d "$1/lib/pkgconfig" ]; then
            export PKG_CONFIG_PATH="''${PKG_CONFIG_PATH:+$PKG_CONFIG_PATH:}$1/lib/pkgconfig"
          fi
          if [ -d "$1/share/pkgconfig" ]; then
            export PKG_CONFIG_PATH="''${PKG_CONFIG_PATH:+$PKG_CONFIG_PATH:}$1/share/pkgconfig"
          fi
        }
        addEnvHooks "$targetOffset" _unkernelDepHook
        EOF
      '';
    in
    { inherit cc bintools; };
in
import nixpkgs {
  inherit localSystem;
  crossSystem = {
    config = "wasm64-unknown-linux-musl";
    isStatic = true;
    useLLVM = true;
    linker = "lld";
    libc = "musl";
  };
  config = {
    # wasm64-linux is a new unkernel target not yet listed in upstream meta.platforms
    allowUnsupportedSystem = true;
    replaceCrossStdenv = { buildPackages, baseStdenv }:
      let
        tc = mkToolchain buildPackages;
        # Avoid patchelf/auto-patchelf hooks and ELF-only hardening flags.
        cleanStdenv = baseStdenv.override (old: {
          cc = tc.cc;
          hasCC = true;
          extraNativeBuildInputs =
            (buildPackages.lib.filter (p: (p.pname or p.name or "") != "patchelf") (old.extraNativeBuildInputs or [ ]))
            ++ [ buildPackages.pkg-config ];
        });
      in
      buildPackages.stdenvAdapters.addAttrsToDerivation {
        hardeningDisable = [ "all" ];
        dontPatchELF = true;
        dontStrip = true;
      } cleanStdenv;
  };
  crossOverlays = [ (import ./overlay.nix) ] ++ extraOverlays;
}

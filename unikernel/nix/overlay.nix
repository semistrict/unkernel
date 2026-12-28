# SPDX-License-Identifier: GPL-2.0-or-later
# Copyright (C) 2026 unkernel contributors
#
# Nixpkgs cross-overlay for wasm64-unknown-linux-musl (native wasm64 Linux
# unikernels linked directly into arch/wasm).
#
# Most autotools/CMake/Make packages in Nixpkgs cross-compile unmodified once
# stdenv provides wasm64-unknown-linux-musl-cc (driver.mjs). This overlay holds
# minimal target-specific adjustments (e.g., disabling x86/arm hand-written
# assembly in OpenSSL, choosing Lua's POSIX build, disabling dynamic loading
# / dlopen where static linking applies).
final: prev:
let
  lib = final.lib;
  buildPkgs = final.buildPackages;
in
{
  # ncurses: C libraries + tools (no C++ binding since sysroot is C/musl).
  ncurses = prev.ncurses.overrideAttrs (old: {
    configureFlags = (old.configureFlags or [ ]) ++ [
      "--without-cxx"
      "--without-cxx-binding"
      "--without-ada"
    ];
    doCheck = false;
  });

  # zlib builds a clean static libz.a with CHOST=wasm64-unknown-linux-musl.
  zlib = prev.zlib.overrideAttrs (old: {
    configureFlags = [ "--static" ];
    makeFlags = (old.makeFlags or [ ]) ++ [
      "CC=${final.stdenv.cc.targetPrefix}cc"
      "AR=${final.stdenv.cc.targetPrefix}ar"
      "RANLIB=${final.stdenv.cc.targetPrefix}ranlib"
    ];
    doCheck = false;
  });

  # Lua 5.4: POSIX target without readline/dlopen; exercises real Wasm EH setjmp/longjmp.
  lua5_4 = prev.lua5_4.overrideAttrs (old: {
    makeFlags = [
      "PLAT=posix"
      "CC=${final.stdenv.cc.targetPrefix}cc"
      "AR=${final.stdenv.cc.targetPrefix}ar rcu"
      "RANLIB=${final.stdenv.cc.targetPrefix}ranlib"
      "MYCFLAGS=-DLUA_USE_POSIX"
      "MYLIBS=-lm"
    ];
    buildFlags = [ "posix" ];
    installFlags = [ "INSTALL_TOP=${placeholder "out"}" ];
    doCheck = false;
  });

  # SQLite: real SQLite3 CLI + static libsqlite3.a linked against zlib (no readline/dlopen).
  sqlite = (prev.sqlite.override {
    interactive = false;
  }).overrideAttrs (old: {
    configureFlags =
      (lib.filter (f: !(lib.hasPrefix "--enable-readline" f || lib.hasPrefix "--enable-shared" f)) (old.configureFlags or [ ]))
      ++ [
        "--disable-shared"
        "--enable-static"
        "--disable-readline"
        "--disable-load-extension"
      ];
    doCheck = false;
  });

  # oniguruma (regex engine used by jq): static library.
  oniguruma = prev.oniguruma.overrideAttrs (old: {
    configureFlags = (old.configureFlags or [ ]) ++ [
      "--disable-shared"
      "--enable-static"
    ];
    doCheck = false;
  });

  # jq: JSON processor statically linked against oniguruma (no docs/manpage build needed).
  jq = prev.jq.overrideAttrs (old: {
    configureFlags =
      (lib.filter (f: !(lib.hasPrefix "--enable-docs" f)) (old.configureFlags or [ ]))
      ++ [
        "--disable-shared"
        "--enable-static"
        "--disable-docs"
        "--disable-valgrind"
        "--with-oniguruma=${final.oniguruma}"
      ];
    # Avoid running the cross-compiled binary during build/check.
    doCheck = false;
    doInstallCheck = false;
  });

  # OpenSSL: portable C linux-generic64 target (no x86/arm asm, no DSO/shared libs).
  openssl = prev.openssl.overrideAttrs (old: {
    configureScript = "./Configure";
    configurePlatforms = [ ];
    configureFlags = [
      "linux-generic64"
      "no-asm"
      "no-shared"
      "no-dso"
      "no-async"
      "no-tests"
      "no-apps"
      "no-docs"
      "no-legacy"
      "--prefix=${placeholder "out"}"
      "--libdir=lib"
    ];
    # Ensure Configure uses our cross compiler instead of host cc.
    preConfigure = (old.preConfigure or "") + ''
      export CC="${final.stdenv.cc.targetPrefix}cc"
      export AR="${final.stdenv.cc.targetPrefix}ar"
      export RANLIB="${final.stdenv.cc.targetPrefix}ranlib"
      export CROSS_COMPILE=""
    '';
    # OpenSSL expects a single `out` output when overridden minimally, keep multi-output happy:
    outputs = [ "out" ];
    postInstall = "";
    postFixup = "";
    doCheck = false;
  });

  # curl: HTTP/HTTPS client statically linked against OpenSSL + zlib.
  curl = (prev.curl.override {
    opensslSupport = true;
    zlibSupport = true;
    brotliSupport = false;
    zstdSupport = false;
    idnSupport = false;
    pslSupport = false;
    ldapSupport = false;
    http2Support = false;
    http3Support = false;
    scpSupport = false;
    gssSupport = false;
    c-aresSupport = false;
    websocketSupport = false;
  }).overrideAttrs (old: {
    configureFlags =
      (lib.filter (f: !(lib.hasPrefix "--enable-shared" f || lib.hasPrefix "--with-ca-" f)) (old.configureFlags or [ ]))
      ++ [
        "--disable-shared"
        "--enable-static"
        "--with-openssl=${final.openssl}"
        "--with-zlib=${final.zlib}"
        "--with-ca-bundle=/etc/ssl/certs/ca-certificates.crt"
        "--disable-manual"
        "--disable-docs"
        "--disable-ntlm"
        "--disable-ldap"
        "--disable-ldaps"
        "--disable-rtsp"
        "--disable-dict"
        "--disable-telnet"
        "--disable-tftp"
        "--disable-pop3"
        "--disable-imap"
        "--disable-smb"
        "--disable-smtp"
        "--disable-gopher"
        "--disable-mqtt"
      ];
    postInstall = (old.postInstall or "") + ''
      mkdir -p "''${devdoc:-$out}" "''${man:-$out}"
    '';
    doCheck = false;
    doInstallCheck = false;
  });

  # CPython 3.14 minimal (static musl build, MODULE_BUILDTYPE=static).
  # In cross/static builds some stripped globs (e.g. idle/tkinter) can be empty;
  # make `rm -R` tolerant with `-f` and relax Nix reference checks for static unikernels.
  python3Minimal = prev.python3Minimal.overrideAttrs (old: {
    postInstall = builtins.replaceStrings [ "rm -R " "rm $out" ] [ "rm -rf " "rm -f $out" ] (old.postInstall or "");
    allowedReferences = null;
    disallowedReferences = [ ];
    doCheck = false;
    doInstallCheck = false;
  });

  # PostgreSQL 17 backend (single-process --single/--boot native wasm64 unikernel).
  # Adds __wasm__ GCC atomic spinlocks, skips uid 0 check (PID 1 unikernel), and
  # satisfies the 56-byte SysV shmem interlock in-process while keeping real mmap()
  # for shared_buffers (up to 64 MiB contiguous via ARCH_FORCE_MAX_ORDER=14).
  postgresql_17 = (prev.postgresql_17.override {
    icuSupport = false;
    gssSupport = false;
    ldapSupport = false;
    pamSupport = false;
    systemdSupport = false;
    perlSupport = false;
    pythonSupport = false;
    tclSupport = false;
    nlsSupport = false;
    lz4Support = false;
    zstdSupport = false;
    uringSupport = false;
    openssl = null;
    libxml2 = null;
    libxslt = null;
    readline = null;
    zlib = null;
  }).overrideAttrs (old: {
    postPatch = (old.postPatch or "") + ''
      sed -i 's/wasm32/wasm32 | wasm64/g' config/config.sub || true
      python3 - <<'PYEOF'
from pathlib import Path
sl = Path("src/include/storage/s_lock.h")
s = sl.read_text()
s = s.replace("#if !defined(HAS_TEST_AND_SET)", """
#if defined(__wasm__)
#define HAS_TEST_AND_SET
typedef unsigned char slock_t;
#define TAS(lock) (__sync_lock_test_and_set((lock), 1))
#define S_UNLOCK(lock) (__sync_lock_release((lock)))
#endif

#if !defined(HAS_TEST_AND_SET)""", 1)
sl.write_text(s)

mn = Path("src/backend/main/main.c")
m = mn.read_text()
m = m.replace("check_root(progname);", "#ifndef __wasm__\n\tcheck_root(progname);\n#endif", 1)
mn.write_text(m)

sh = Path("src/backend/port/sysv_shmem.c")
h = sh.read_text()
h = h.replace(
    "static void *\nInternalIpcMemoryCreate(IpcMemoryKey memKey, Size size)\n{",
    "static void *\nInternalIpcMemoryCreate(IpcMemoryKey memKey, Size size)\n{\n#ifdef __wasm__\n\treturn calloc(1, size);\n#endif",
    1,
)
h = h.replace(
    "bool\nPGSharedMemoryIsInUse(unsigned long id1, unsigned long id2)\n{",
    "bool\nPGSharedMemoryIsInUse(unsigned long id1, unsigned long id2)\n{\n#ifdef __wasm__\n\treturn false;\n#endif",
    1,
)
sh.write_text(h)

# Prevent Clang from inlining per-command functions into single-entry PostgresMain(),
# since V8 has no Wasm OSR and a single-entry loop stays in Liftoff forever.
pgc = Path("src/backend/tcop/postgres.c")
pc = pgc.read_text()
for sig in [
    "static int\nInteractiveBackend(StringInfo inBuf)",
    "static int\nSocketBackend(StringInfo inBuf)",
    "static int\nReadCommand(StringInfo inBuf)",
    "static void\nexec_simple_query(const char *query_string)",
]:
    pc = pc.replace(sig, "__attribute__((noinline))\n" + sig, 1)
pgc.write_text(pc)
PYEOF
    '';
    configureFlags = (old.configureFlags or [ ]) ++ [
      "--with-system-tzdata=/usr/share/zoneinfo"
      "--without-icu"
      "--without-readline"
      "--without-zlib"
      "--without-openssl"
      "--disable-rpath"
      "pgac_cv_snprintf_long_long_int_modifier=ll"
      "pgac_cv_snprintf_size_t_support=yes"
    ];
    buildPhase = ''
      runHook preBuild
      make -j$NIX_BUILD_CORES -C src/backend generated-headers
      make -j$NIX_BUILD_CORES -C src/port all
      make -j$NIX_BUILD_CORES -C src/common all
      make -j$NIX_BUILD_CORES -C src/backend postgres
      runHook postBuild
    '';
    installPhase = ''
      runHook preInstall
      mkdir -p "$out/bin" "$out/share/postgresql"
      cp src/backend/postgres "$out/bin/postgres"
      cp -r src/backend/catalog/*.bki src/backend/catalog/*.sql src/backend/utils/misc/postgresql.conf.sample "$out/share/postgresql/" 2>/dev/null || true
      runHook postInstall
    '';
    outputs = [ "out" ];
    doCheck = false;
    doInstallCheck = false;
  });

  # Helper: wrap any cross-built package binary into a standalone .wasm + Node 26+ .mjs / .html unikernel.
  wrapUnikernel = {
    pkg,
    bin ? pkg.pname or pkg.name,
    name ? bin,
    rootfs ? null,
    caCerts ? false,
    cmdline ? "console=hvc0 quiet",
    env ? { },
    args ? [ ],
    memoryMiB ? 64,
    net ? false,
    wrapper ? "node",
    singleFile ? false,
  }:
    let
      envArgs = lib.concatStringsSep " " (
        lib.mapAttrsToList (k: v: ''--env ${lib.escapeShellArg "${k}=${v}"}'') env
      );
      extraArgs = lib.concatStringsSep " " (map (a: ''--arg ${lib.escapeShellArg a}'') args);
      netArg = lib.optionalString net "--net";
      singleArg = lib.optionalString singleFile "--single-file";
      nodeBin = buildPkgs.nodejs_26 or buildPkgs.nodejs_24;
    in
    buildPkgs.stdenvNoCC.mkDerivation {
      name = "${name}-unikernel";
      dontUnpack = true;
      nativeBuildInputs = [ nodeBin ];
      buildPhase = ''
        mkdir -p "$out/bin"
        rootfs_arg=""
        ${lib.optionalString (rootfs != null || caCerts) ''
          mkdir -p rootfs
          ${lib.optionalString (rootfs != null) ''
            cp -a "${rootfs}/." rootfs/
          ''}
          ${lib.optionalString caCerts ''
            mkdir -p rootfs/etc/ssl/certs
            cp "${buildPkgs.cacert}/etc/ssl/certs/ca-bundle.crt" rootfs/etc/ssl/certs/ca-certificates.crt
          ''}
          rootfs_arg="--rootfs rootfs"
        ''}
        node ${../tools}/wrap.ts \
          "${lib.getBin pkg}/bin/${bin}" \
          -o "$out/bin/${name}.wasm" \
          --name ${lib.escapeShellArg name} \
          --cmdline ${lib.escapeShellArg cmdline} \
          --mem "${toString memoryMiB}" \
          --wrapper ${lib.escapeShellArg wrapper} \
          ${netArg} ${singleArg} ${envArgs} ${extraArgs} $rootfs_arg
      '';
      installPhase = "true";
    };

  # Ready-to-run wrapped unikernels with embedded rootfs / stdlib / CA certs.
  curlUnikernel = final.wrapUnikernel {
    pkg = final.curl.bin;
    bin = "curl";
    name = "curl";
    caCerts = true;
    net = true;
    memoryMiB = 64;
  };

  python3Unikernel =
    let
      py = final.python3Minimal;
      pyRootfs = buildPkgs.runCommand "python3-unikernel-rootfs" { } ''
        mkdir -p "$out/usr/lib"
        cp -a "${py}/lib/python3."* "$out/usr/lib/"
      '';
    in
    final.wrapUnikernel {
      pkg = py;
      bin = "python3";
      name = "python3";
      rootfs = pyRootfs;
      env = {
        PYTHONHOME = "/usr";
        PYTHONDONTWRITEBYTECODE = "1";
      };
      memoryMiB = 128;
      net = true;
    };
}

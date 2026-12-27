{ pkgs, crane }:
let
  inherit (pkgs) lib;
  fs = lib.fileset;
  root = ../.;
  manifest = lib.importTOML ../Cargo.toml;
  msrv = (lib.importTOML ../crates/ediabas/Cargo.toml).package.rust-version;

  # ---- sources: only what a derivation reads, so that a change elsewhere does not rebuild it

  source =
    paths:
    fs.toSource {
      inherit root;
      fileset = fs.unions paths;
    };
  cargoFiles = [
    ../Cargo.toml
    ../Cargo.lock
    ../crates
    ../proofs/Cargo.toml
    ../proofs/src
  ];
  toolFiles = [
    (fs.fileFilter (f: f.hasExt "py" || f.hasExt "c") ../tools)
    ../crates/ediabas/src # the scripts read the list of opcodes and the trace messages
  ];

  # ---- Rust

  rust = pkgs.rust-bin.stable.latest;
  craneWith = toolchain: (crane.mkLib pkgs).overrideToolchain (_: toolchain);
  craneLib = craneWith (
    rust.minimal.override {
      extensions = [
        "clippy"
        "rustfmt"
      ];
    }
  );

  common = {
    pname = "ediabas";
    inherit (manifest.workspace.package) version;
    src = source cargoFiles;
    strictDeps = true;
  };
  cargoArtifacts = craneLib.buildDepsOnly (common // { cargoExtraArgs = "--locked --workspace"; });

  # Type check only, with other toolchains or targets
  cargoCheck =
    name: toolchain: args:
    (craneWith toolchain).mkCargoDerivation (
      common
      // {
        pname = "ediabas-${name}";
        cargoArtifacts = null;
        buildPhaseCargoCommand = "cargo check --locked ${args}";
        installPhaseCommand = "mkdir $out";
        doInstallCargoArtifacts = false;
      }
    );

  binaries =
    pname: bins:
    craneLib.buildPackage (
      common
      // {
        inherit pname cargoArtifacts;
        cargoExtraArgs = "--locked -p ediabas " + lib.concatMapStringsSep " " (b: "--bin ${b}") bins;
        doCheck = false; # `checks.test`
      }
    );
  ediabastest = (binaries "ediabastest" [ "ediabastest" ]).overrideAttrs {
    meta = {
      description = "Runs jobs of EDIABAS programs (SGBD files), like EdiabasTest of EdiabasLib";
      license = lib.licenses.gpl3Plus;
      mainProgram = "ediabastest";
    };
  };

  # ---- comparison with the original and proofs.  They are only known to work on this system.

  python = pkgs.python3;
  compared = pkgs.stdenv.hostPlatform.system == "x86_64-linux";
  oracle = pkgs.callPackage ./oracle.nix { };
  kani = pkgs.callPackage ./kani.nix { };
  testHost = binaries "ediabas-test-binaries" [
    "ediabas-host"
    "ediabastest"
  ];
  environment = {
    ORACLE = "${oracle.host}/lib/oracle-host/OracleHost.dll";
    ORACLE_CLI = "${oracle.cli}/lib/oracle-cli/EdiabasTest.dll";
    UPSTREAM = "${oracle.upstream}/EdiabasLib";
  };
  compareInputs = [
    oracle.runtime
    pkgs.gcc # for tools/serial_shim.c
    pkgs.openssl
    python
  ];

  script =
    name: inputs: env: text:
    pkgs.runCommand "ediabas-${name}" ({ nativeBuildInputs = inputs; } // env) ''
      export HOME=$TMPDIR
      ${text}
      touch $out
    '';
  compare =
    name: command:
    script "compare-${name}" compareInputs environment ''
      cd ${source toolFiles}/tools
      HOST=${testHost}/bin/ediabas-host
      python3 ${command}
    '';

  # The interfaces: threads and time limits decide some outcomes, so this is no check
  compareInterfaces = pkgs.writeShellApplication {
    name = "compare-interfaces";
    runtimeInputs = compareInputs;
    text = ''
      if [ $# -lt 2 ]; then
        echo "usage: compare-interfaces <seed> <number of cases> [enet|secure|adapter|serial]..." >&2
        exit 2
      fi
      seed=$1 count=$2
      shift 2
      [ $# -gt 0 ] || set -- enet secure adapter serial
      work=$(mktemp -d)
      echo "traces in $work"
      cd ${source toolFiles}/tools
      status=0
      for suite in "$@"; do
        echo "== $suite"
        python3 -B "''${suite}_test.py" "$seed" "$count" "$work/$suite" ${environment.ORACLE} ${testHost}/bin/ediabas-host || status=1
      done
      exit $status
    '';
  };

  shellTools = [
    (rust.default.override {
      extensions = [
        "rust-src"
        "rust-analyzer"
      ];
    })
    python
    pkgs.nixfmt
  ];
in
{
  packages = {
    default = ediabastest;
    inherit ediabastest;
  }
  // lib.optionalAttrs compared {
    oracle-host = oracle.host;
    oracle-cli = oracle.cli;
    inherit kani;
  };

  apps = lib.optionalAttrs compared {
    compare-interfaces = {
      type = "app";
      program = lib.getExe compareInterfaces;
      meta.description = "Compares ENET, TLS, adapters and serial port with the original";
    };
  };

  checks = {
    inherit ediabastest;
    test = craneLib.cargoTest (
      common
      // {
        inherit cargoArtifacts;
        cargoExtraArgs = "--locked --workspace";
      }
    );
    clippy = craneLib.cargoClippy (
      common
      // {
        inherit cargoArtifacts;
        cargoClippyExtraArgs = "--workspace --all-targets -- -D warnings";
      }
    );
    doc = craneLib.cargoDoc (
      common
      // {
        inherit cargoArtifacts;
        cargoDocExtraArgs = "--no-deps -p ediabas -p ediabas-kernel";
        env.RUSTDOCFLAGS = "-D warnings";
      }
    );
    fmt = craneLib.cargoFmt common;
    msrv = cargoCheck "msrv" pkgs.rust-bin.stable."${msrv}.0".minimal "";
    windows = cargoCheck "windows" (rust.minimal.override {
      targets = [ "x86_64-pc-windows-gnu" ];
    }) "--target x86_64-pc-windows-gnu";

    nixfmt = script "nixfmt" [ pkgs.nixfmt ] { } ''
      nixfmt --check ${
        source [
          ../flake.nix
          (fs.fileFilter (f: f.hasExt "nix") ./.)
        ]
      }/{flake.nix,nix/*.nix}
    '';

    # Files in the repository that a script has written
    generated =
      script "generated" [ python ]
        {
          SRC = source (
            toolFiles
            ++ [
              ../proofs
              ../crates/ediabas/tests
            ]
          );
        }
        ''
          python3 $SRC/proofs/il2rust.py $SRC/proofs/ediabasnet.il.txt reference.rs
          diff reference.rs $SRC/proofs/src/reference.rs
          mkdir fixture
          python3 $SRC/tools/make_fixture.py fixture
          for f in fixture/*; do
            cmp $f $SRC/crates/ediabas/tests/data/''${f##*/}
          done
        '';
  }
  // lib.optionalAttrs compared {
    # What the proofs take for the original is its compiled code
    il = script "il" compareInputs environment ''
      sh ${../proofs/dump_il.sh} $ORACLE | diff - ${../proofs/ediabasnet.il.txt}
    '';

    # Fixed seeds: the same cases every time
    compare-vm = compare "vm" "fuzz_vm.py 6001 100 $TMPDIR/work $ORACLE $HOST trace";
    compare-numbers = compare "numbers" "fuzz_num.py 6001 50000 $ORACLE $HOST";
    compare-simulation = compare "simulation" "fuzz_sim.py 6001 3000 $TMPDIR/work $ORACLE $HOST";
    compare-cli = compare "cli" "compare_cli.py 6001 60 $TMPDIR/work $ORACLE_CLI ${testHost}/bin/ediabastest $UPSTREAM";

    proofs = craneLib.mkCargoDerivation (
      common
      // {
        pname = "ediabas-proofs";
        cargoArtifacts = null;
        nativeBuildInputs = [
          kani
          pkgs.z3
        ];
        buildPhaseCargoCommand = "(cd proofs && cargo-kani)";
        installPhaseCommand = "mkdir $out";
        doInstallCargoArtifacts = false;
      }
    );
  };

  devShells = {
    default = pkgs.mkShell { packages = shellTools; };
  }
  // lib.optionalAttrs compared {
    # Also for tools/*.py, proofs and oracle; has to build the original first
    full = pkgs.mkShell (
      environment
      // {
        packages =
          shellTools
          ++ lib.remove oracle.runtime compareInputs
          ++ [
            oracle.sdk
            kani
            pkgs.z3
          ];
      }
    );
  };

  formatter = pkgs.nixfmt-tree;
}

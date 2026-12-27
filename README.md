# ediabas-rs

Rust port of the core of [EdiabasLib](https://github.com/uholeschak/ediabaslib) (commit `875a7b89`), without C or .NET
code. It gives the same results and sends the same telegrams, but has its own programming interface. The last state
that also follows the structure of the original has the tag `strict-port-baseline`. The code here has no `unsafe`; the libraries for serial ports and network adapters call the operating system
with it. License: GPLv3 like the original, see `NOTICE.md`.

## What is ported

| Part | State |
|---|---|
| BEST/1 interpreter: every opcode that the original implements | done |
| `.prg`/`.grp` files, `USES`, group files, tables, virtual jobs, result formats | done |
| Configuration, `EDIABAS.INI`, trace files | done |
| Simulation files (`.sim`) for OBD, EDIC, ADS, ENET and RPLUS | done |
| ENET to a vehicle: HSFZ and DoIP over TCP, UDP detection | done, tested only against a scripted ECU |
| DoIP over TLS, authentication by service 29 (S29), allocation of an ICOM | done, tested only against a scripted ECU |
| Command line tool like `EdiabasTest` | done (`ediabastest`) |
| Serial port (K-line and D-CAN cables): DS1, DS2, KWP1281, KWP2000, KWP2000*, BMW-FAST, D-CAN, concept 1 and 3 | done, tested only against a scripted ECU |
| Adapters with the replacement firmware: `DEEPOBDWIFI[:<ip>[:<port>]]`, `BLUETOOTH:<serial port>`; also TP2.0 and ISO-TP | done, tested only against a scripted adapter |
| ELM327, STN, Carly and WGSoft adapters: `ELM327WIFI[:<ip>[:<port>]]` | done, tested only against a scripted adapter |
| FTDI D2XX driver, Bluetooth by device address, Android variants, transmit cache, voltage sampler, compressed trace files (`CompressTrace`) | not ported |
| RPLUS/NMP protocol | not ported, fails with a trace message |
| `api32`/`apiNET` wrappers, `UdsFileReader`, Android app, tools, firmware | not ported |

Nothing here has been tried on a real vehicle, with a real cable or with a real adapter.

## Use

```
cargo build --release
target/release/ediabastest --cfg="Simulation=1;SimulationPath=/path/to/sim" -s /path/to/cmd.prg -j "JOB#arg1;arg2#RESULT"
```

```rust
use ediabas::{Environment, Obd, Port, Settings};

let settings = Settings {
    ecu_path: Some("/path/to/ecu".into()),
    ..Default::default()
};
let env = Environment::new();
let mut ed = env.open(settings, Obd::new(Port::Serial("/dev/ttyUSB0".into())))?;
let mut ecu = ed.load("d_motor")?;

let results = ecu.job("STATUS_LESEN").arg("abc").arg(12).run()?;
let status: &str = results.get("JOB_STATUS")?;
for set in results.sets() {
    let value: f64 = set.get("STAT_WERT")?;
}
```

* `Environment` is what several instances share: the shared memory of the programs and connections that are kept
  open. There is no global state; different environments know nothing of each other.
* `Ediabas` owns its interface and can be moved to another thread. `Ecu` is a loaded program and borrows it.
* `Results` are independent of both.
* `Settings` are typed. Setting `simulation` replaces the vehicle by simulation files. `Settings::parse("IfhTrace=3;...")`
  and `Settings::set` take the names of the original, which programs use as well.
* `Error` tells what is wrong: an EDIABAS error with its code (`ErrorCode`), a damaged program, a file, a setting.

### Interfaces

`ObdComPort` selects the connection like in the original, for example `/dev/ttyUSB0`, `COM3`,
`BLUETOOTH:/dev/rfcomm0`, `DEEPOBDWIFI:192.168.0.10` or `ELM327WIFI:192.168.0.10`:

```
target/release/ediabastest --cfg="ObdComPort=/dev/ttyUSB0" -s /path/to/cmd.prg -j "JOB"
```

Without an address, `DEEPOBDWIFI` uses `192.168.4.1:23` if this computer is in the wireless network of an adapter with
ESP-Link, and `192.168.0.10:35000` otherwise. `ELM327WIFI` always uses `192.168.0.10:35000`. Nothing is scanned, and the
original does not do that either.

The original assumes that whatever is behind a serial port measures the baud rate of a 5 baud initialization and
handles KWP1281 blocks by itself. Plain K-line cables do neither, so those protocols fail with them in both
programs. A program that uses the library can turn the assumption off with `Obd::features`;
`ediabastest` has no switch for it.

FTDI cables work through the serial port driver of the operating system. Its latency timer (16 ms by default)
has to be low, usually 1 ms, for the short timeouts of these protocols.

### Secured connections

Newer vehicles want DoIP over TLS and an authentication with certificates. The settings have the names of the original:

| Setting | Meaning |
|---|---|
| `NetworkProtocol=SSL` | DoIP over TLS |
| `SslSecurityPath` | Directory with the trusted certificates (PEM), in files with a number as extension |
| `Authentication=S29` | Authentication by service 29 after connecting |
| `S29Path` | Directory with the key of this computer and the certificates for it. Default: `S29/Certificates` next to `SslSecurityPath` |
| `selectCertificate` | Name of the certificate chain there, without `.pem` |
| `JSONRequestPath`, `JSONResponsePath` | Directories to request a certificate for the vehicle, and to take over the answer as `S29-<VIN>.pem` |
| `EnetIcomAllocate=1` | Reserves an ICOM while connected; `EnetKeepIcomAllocated=1` does not release it |

The key of this computer is created on first use, as `<computer name>.p12` with the public key in
`<computer name>_public.pem`. Both programs can read the files of the other one. **The password of the `.p12` file is
a constant of the original and therefore public**, so protect the file itself. The vehicle only accepts certificates that the
manufacturer has issued for this key; this program cannot create them. A program that uses the library can
supply them while the connection is made, with `Enet::certificate_source`.

The TLS connection uses `rustls` with the cryptography of the [RustCrypto](https://github.com/RustCrypto) project, because
that needs no C code. The library that joins the two, `rustls-rustcrypto`, is a **pre-release, and its authors advise to use it
at one's own risk**.

## Development with Nix

`flake.nix` pins everything that is needed:

| Command | Meaning |
|---|---|
| `nix develop` | Rust with `clippy`, `rustfmt` and `rust-analyzer`, Python |
| `nix develop .#full` | also .NET, the compiled original, Kani, Z3 and OpenSSL, for everything in `tools` and `proofs` |
| `nix flake check` | all checks |
| `nix run .#compare-interfaces -- <seed> <cases>` | compares ENET, TLS, adapters and serial port with the original |
| `nix build` | `ediabastest` |
| `nix fmt` | formats the Nix files |

The checks are the tests, `clippy`, documentation and formatting, a type check with the oldest supported Rust and for Windows,
the proofs, that generated files are up to date, and comparisons with the original for the interpreter, numbers,
simulation files and the command line. The interfaces are not among them, because time limits decide some of their cases.
Proofs, comparisons and `.#full` exist for `x86_64-linux` only.

## Layout

* `crates/ediabas-kernel`: arithmetic, flags, branches, register file (`no_std`, pure functions)
* `crates/ediabas`: the library (needs Rust 1.89), `ediabastest`, and `ediabas-host` (test driver)
* `proofs`: machine-checked equality of the kernel and the compiled C#
* `oracle`: projects that build the original for the comparison
* `tools`: fuzzers and comparison scripts
* `nix`: packages and checks of the flake

`docs/EQUIVALENCE.md` says what "identical output" means here, what is proved, what is only tested and how to
repeat it.

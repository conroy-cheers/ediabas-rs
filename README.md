# ediabas-rs

Rust port of the core of [EdiabasLib](https://github.com/uholeschak/ediabaslib) (commit `875a7b89`), without C or .NET
code. The code here has no `unsafe`; the libraries for serial ports and network adapters call the operating system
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
use ediabas::{Ediabas, Interface, Port};

let mut ed = Ediabas::builder()
    .ecu_path("/path/to/ecu")
    .interface(Interface::Obd(Port::Serial("/dev/ttyUSB0".into())))
    .build()?;
ed.resolve_sgbd_file("d_motor")?;

let results = ed.job("STATUS_LESEN").arg("abc").arg(12).run()?;
let status: &str = results.get("JOB_STATUS")?;
for set in results.sets() {
    let value: f64 = set.get("STAT_WERT")?;
}
```

This typed layer (`ediabas::api`) only calls the functions of `Ediabas`, which follow the original
(`set_config`, `set_arg_string`, `execute_job`, `result_sets` ...). `.simulation("/path/to/sim")` replaces the
vehicle by simulation files, `.config("IfhTrace", "3")` passes any other setting of the original.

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
programs. A program that uses the library can turn the assumption off with `Builder::line_features`;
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
supply them while the connection is made, with `Builder::certificate_source`.

The TLS connection uses `rustls` with the cryptography of the [RustCrypto](https://github.com/RustCrypto) project, because
that needs no C code. The library that joins the two, `rustls-rustcrypto`, is a **pre-release, and its authors advise to use it
at one's own risk**.

## Layout

* `crates/ediabas-kernel`: arithmetic, flags, branches, register file (`no_std`, pure functions)
* `crates/ediabas`: the library (needs Rust 1.89), `ediabastest`, and `ediabas-host` (test driver)
* `proofs`: machine-checked equality of the kernel and the compiled C#
* `oracle`: projects that build the original for the comparison
* `tools`: fuzzers and comparison scripts

`docs/EQUIVALENCE.md` says what "identical output" means here, what is proved, what is only tested and how to
repeat it.

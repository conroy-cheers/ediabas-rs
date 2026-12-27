# Equivalence with the original

## 1. What can be proved

"The C# program and the Rust program give identical output" is not one theorem anybody can prove today for all of
EdiabasLib. That needs a formal semantics of both sides, and there is none that covers the C# side: the base class
library (number formatting, cp1252, `Math.Pow`), threads, sockets and the clock. So the work is split:

| Layer | Method | Strength |
|---|---|---|
| Integer arithmetic, flags, jumps, register file | proof from the compiled C# (section 4) | all inputs |
| Interpreter, files, formats, simulation, trace | differential fuzzing against the original | tested inputs |
| ENET transport | both sides against the same scripted ECU | tested scenarios |
| Serial port, adapters, ELM327 | both sides against the same scripted ECU or adapter | tested scenarios |

The next step would be a formal specification of the BEST/1 machine (small-step semantics) and a proof that the
Rust interpreter implements it. The C# side then still has to be related to the specification, by a translation of
its IL as in section 4 or by tests.

## 2. What has to be defined first

1. **Reference.** Commit *and* runtime. The same C# source behaves differently: `(uint)-1.0` is 0 on .NET 9 and later
   and 0xFFFFFFFF on 64 bit .NET Framework, which changes results of `rtoi`. Here: commit `875a7b89`, .NET 10, Linux x64.
   `FloatCast::Framework` exists in the library but is not tested.
2. **Observables.** Result sets (names, types, order, value bits), error codes, events, bytes on the wire, trace text,
   exception text, timing. Here: all of them except timing and the exceptions of section 3.
3. **Inputs.** Only well-formed SGBD files, or any byte code? Here: any, including damaged files.
4. **Environment as explicit input.** Clock, file system and its case sensitivity, configuration, shared memory,
   abort callback, ECU answers with their arrival times, for a serial port also the state of DSR. Even the trace level is an input: at level 2 the original
   evaluates operands once more for the log, and that can raise an error by itself.
5. **Policy for errors of the original.** Here: they are kept. Every deviation is listed in section 3.
6. **Numbers.** IEEE 754 is not enough: `Pow` and `Log10` are not specified to the last bit, NaN sign and payload are
   free, and shortest decimal digits have ties (2^-24 is `5.960464477539063E-08` in .NET and ends in 2 in Rust).
7. **Text.** cp1252 with best-fit fallback, casing rules, sort order of names.
8. **Termination and resources.** Equality can only be claimed for runs that end. An endless `ENDE` job hangs both.
9. **Concurrency.** Which interleavings count as equal? Telegrams left over from one request race with the next
   send in the original, so one input has several correct outcomes. The same holds for the frequent mode, where
   the result of a job depends on how many telegrams have passed by then.
10. **Trusted base.** Section 4 lists it for the existing proofs.

## 3. Known deviations

* Sign and payload of NaN are not compared.
* Exceptions raised inside the .NET library: the text is reproduced where the fuzzers found it, otherwise not. Texts
  of socket exceptions differ.
* The original keeps a pointer to the last created instance in its static register list. Several instances at a
  time are independent here.
* Numbers with a currency symbol in configuration values are not accepted.
* The ENET control connection is closed at the next use, not by a two-second timer.
* `ediabastest` prints no stack traces. Result names are sorted like ICU does for ASCII; other characters by code point.
* Transports that are not ported: see `README.md`.

Serial interfaces:

* The break signal of a 5 baud initialization is switched on and off for the length of each bit. .NET on Linux
  sends a break of fixed length (`tcsendbreak`) instead, which is no usable wake-up pattern.
* TP2.0 or ISO-TP on a plain serial port, and a first frame with less than 5 bytes at an ELM327, end the process of the
  original with an unhandled exception. Here the job gets an error (`EDIABAS_IFH_0003` or no answer). In general an
  error in the communication thread becomes an error of the job and does not end the process.
* If the driver rejects the baud rate 0, the original waits forever. Here the job gets `EDIABAS_IFH_0003`.
* The communication thread of the original handles one empty request when it starts. That is left out; it has no
  visible effect.
* A parameter that is changed while the communication thread works reaches it at its next action.
* The order in which baud rate and parity are set while a port is opened differs; the final settings are equal.

## 4. The proofs

`proofs/ediabasnet.il.txt` is the IL of the compiled C# methods. `il2rust.py` translates it to Rust
(`reference.rs`), and [Kani](https://github.com/model-checking/kani) checks that `ediabas-kernel` agrees with it for
**all** operand values, flags and operand widths, valid or not:

* `comp subb subc adds addc mult divs and or xor not test asr lsl lsr asl`: stored values, flags, and error
* the 14 conditional jumps, `jt`, `jnt`: taken or not, and flags unchanged for the conditional jumps
* flag word (`pushf`, `popf`), and `Flags.UpdateFlags`
* reading and writing every B, A, I and L register on any content of the shared 32 bytes
* no panic, overflow or out-of-range access in the kernel for these calls

For `not` the operand value is assumed to fit its width.

**Trusted, not proved:** `il2rust.py`, `model.rs` (operand access is a small handwritten model), the C# compiler's IL
as the meaning of the source, the .NET JIT, Kani, CBMC, Z3 and rustc.

**Not covered:** everything outside the kernel, in particular operand decoding and how the interpreter calls the
kernel, strings, tables, floating point and I/O. While the kernel was being separated, a wrong error for operands of
invalid width got into the interpreter. All proofs still passed; the fuzzer found it.

`proofs/mutants.py` applies 12 single errors to the kernel; the proofs reject every one.

## 5. The tests

The original runs on .NET 10. This table is the state before the serial interfaces were added:

| Test | Amount | Differences |
|---|---|---|
| `fuzz_vm.py` with instruction trace, seeds 1-300 and 5000-5799 | 3,300 cases, 7.6 million trace lines | 0 |
| `fuzz_vm.py` without trace, seeds 20000-20499 | 1,500 | 0 |
| `compare.py`, sample SGBDs with the sample simulations of the original | 1,700 cases, 1.12 million lines | 0 |
| `fuzz_sim.py`, seeds 1-4 | 735,000 questions to simulation files | 0 |
| `fuzz_num.py`, seeds 101-103 | 900,000 number conversions | 0 |
| `compare_cli.py`, seeds 1-4 | 710 command lines | 0 |
| `enet_test.py`, seeds 1, 2, 4, 5, 6 | 250 conversations, 676 telegrams | 0 |
| `clock_test.py` | `date`, `time`, `ticks` | 0 |

After the serial interfaces were added, the sources were formatted with `rustfmt`, the `clippy` findings fixed and the
typed layer `ediabas::api` added. Everything was repeated with that state:

| Test | Amount | Differences |
|---|---|---|
| `fuzz_vm.py` with trace, seed 9700 | 900 cases, 2,072,376 trace lines | 0 |
| `compare.py` | the same 1,700 cases, and 16 with all virtual jobs | 0 |
| `fuzz_sim.py`, seed 71 | 105,000 questions | 0 |
| `fuzz_num.py`, seed 171 | 100,000 number conversions | 0 |
| `compare_cli.py`, seed 61 | 60 command lines | 1: order of a result name with `£`, see section 3 |
| `enet_test.py`, seed 61 | 50 conversations, 105 telegrams | 0 |
| `serial_test.py`, seed 112 | 250 conversations, 2,039 telegrams | 0 |
| `adapter_test.py`, seed 111 | 250 conversations, 3,450 telegrams | 0 |
| `clock_test.py` | `date`, `time`, `ticks` | 0 |
| `cargo kani`, `proofs/mutants.py` | 24 proofs, 12 mutants | all hold, all rejected |

The typed layer is not part of the original; `cargo test` checks it with a small SGBD (`tools/make_fixture.py`).

164 of 184 opcodes complete in the traced runs. `generr` always raises. `date`, `time`, `ticks` have their own test. The
other 16 (`jtsr ret tosp xdownl xstoptr xsendr xrecv xinfo xparraw pcall xopen xclose xcloseex xswitch xsendex
xrecvex`) are not implemented by the original either and raise the same error here.

"0 differences" says nothing about code that the generator does not reach. `coverage.py` counts opcodes and messages,
`mutate.py` plants errors in the Rust sources and lists those that nobody notices. The survivors were read; most are
equivalent or only matter for the serial transport. Weakly covered: "Overriding UDS" (EDIC, a few cases) and
`ObdDisable...` settings (not generated).

### Serial interfaces

`serial_test.py` runs both programs on a pseudo terminal. `serial_shim.c` is preloaded into both and records every
baud rate, parity, DTR change, break and byte in one list with times. `adapter_test.py` plays an adapter with the
replacement firmware (TCP or pseudo terminal) or an ELM327 (TCP). Compared are the results, all bytes sent, changes of
the line, the pattern of the 5 baud address, and the complete trace.

| Test before the formatting | Conversations | With an answer of the ECU | Telegrams | Differences |
|---|---|---|---|---|
| `serial_test.py`, seed 102 | 250 | 134 | 2,062 | 0 |
| `serial_test.py`, seed 105, `KIND=e2000` | 21 | 9 | 27 | 0 |
| `adapter_test.py`, seed 101 | 250 | 142 | 3,909 | 0 |
| `adapter_test.py`, seed 106, `KIND=e2000` | 22 | 3 | 106 | 0 |

Conversations without an answer test errors: wrong parameters, no adapter, missing or damaged telegrams.

What the comparison leaves out:

* Times, apart from the DTR pulses, whose lengths are only reported.
* How often a telegram is repeated in idle times and in frequent mode, and the trace of the telegrams in frequent mode.
* Texts of system exceptions, and two trace lines whose position depends on a race ("ELM rec timeout", "Connection refused").
* Cases in which the order of trace lines of two threads differs are counted, not reported as differences.
* A case with different output is run up to four times. It passes if any run of one side equals any run of the other.

Not every batch was free of differences. Those that remained in earlier ones were traced to the timing or to faults of
the scripts: Rust is a few milliseconds faster per telegram, so a pause, the end of the program or the reading of a
frequent result can fall before or after an event of the other thread. The checks were: other pauses give the same
values, or the same lines, on both sides.

`mutate_line.py` planted 44 single errors in the serial code and compared a selection of cases with each: 29 were
noticed. Six of the other 15 were then compared with every case of the protocols concerned: 4 of them were noticed, by 1
to 17 cases. All 15 lines were also compared with the original by hand and agree with it. So these tests are weaker than
the ones of the interpreter; an error on a rare path can remain.

Thinly covered: 5 baud KWP2000 through an adapter (3 conversations with an answer), the override of the UDS status, the CAN
header of the ELM327 for other tester addresses, errors of the ELM327 while it is being set up, and connections that break. `serial_coverage.py` lists the trace messages that
never appeared.

## 6. Repeat it

Needs the .NET 10 SDK, Python 3, a clone of the original in `$UP`, and for the proofs Kani and Z3.

```
cargo build --release
(cd oracle/OracleHost && dotnet build -c Release -p:EdiabasUpstream=$UP -o /tmp/host)
(cd oracle/EdiabasTest && dotnet build -c Release -p:EdiabasUpstream=$UP -o /tmp/cli)
python3 tools/fuzz_vm.py 1 300 /tmp/w1 /tmp/host/OracleHost.dll target/release/ediabas-host trace
python3 tools/fuzz_sim.py 1 3000 /tmp/w2 /tmp/host/OracleHost.dll target/release/ediabas-host
python3 tools/fuzz_num.py 1 300000 /tmp/host/OracleHost.dll target/release/ediabas-host
python3 tools/enet_test.py 1 50 /tmp/w3 /tmp/host/OracleHost.dll target/release/ediabas-host
python3 tools/serial_test.py 102 250 /tmp/w6 /tmp/host/OracleHost.dll target/release/ediabas-host
python3 tools/adapter_test.py 101 250 /tmp/w7 /tmp/host/OracleHost.dll target/release/ediabas-host
python3 tools/serial_coverage.py /tmp/w6 /tmp/w7
python3 tools/mutate_line.py 1 40 /tmp/w8 /tmp/w7
python3 tools/compare_cli.py 1 150 /tmp/w4 /tmp/cli/EdiabasTest.dll target/release/ediabastest $UP/EdiabasLib

proofs/dump_il.sh /tmp/host/OracleHost.dll > proofs/ediabasnet.il.txt
python3 proofs/il2rust.py proofs/ediabasnet.il.txt proofs/src/reference.rs
(cd proofs && cargo kani)
python3 proofs/mutants.py /tmp/w5
```

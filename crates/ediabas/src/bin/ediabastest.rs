//! Command line tool with the options and the output of the original `EdiabasTest`.
//!
//! Known difference: "Job execution failed" is not followed by a .NET stack trace.

use ediabas::dotnet::{cp1252_encode, eq_ignore_case, format_custom, format_f64, FloatCast};
use ediabas::{
    format, format_result, iface, names, Ediabas, Environment, ErrorCode, ResultData, ResultSet,
    ResultType, Value,
};
use std::cmp::Ordering;
use std::fs::File;
use std::io::{BufWriter, Write};
use std::process::ExitCode;
use std::sync::{
    atomic::{AtomicBool, Ordering::Relaxed},
    Arc, Mutex, MutexGuard, PoisonError,
};

/// Names, takes a value, help text
const OPTIONS: [(&str, bool, &str); 15] = [
    ("cfg", true, "config string."),
    ("s|sgbd", true, "sgbd file."),
    ("p|port", true, "COM port."),
    ("o|out", true, "output file name."),
    ("a|append", false, "append output file."),
    ("ifh", true, "interface handler."),
    ("unit", true, "Unit name."),
    ("store", false, "store results."),
    ("c|compare", false, "compare output."),
    ("alltypes", false, "print all value types."),
    ("continue", false, "continue on error"),
    ("hidelastrespbyte", false, "hide telegram response last byte"),
    ("f|format", true, "format for specific result. <result name>=<format string>"),
    (
        "j|job",
        true,
        "<job name>#<job parameters semicolon separated>#<request results semicolon separated>#<standard job parameters \
         semicolon separated>. For binary job parameters prepend the hex string with| (e.g. |A3C2)",
    ),
    ("h|help", false, "show this message and exit"),
];

#[derive(Default)]
struct Options {
    cfg: Option<String>,
    sgbd: String,
    port: String,
    out: String,
    append: bool,
    ifh: String,
    store: bool,
    compare: bool,
    all_types: bool,
    go_on: bool,
    hide_last: bool,
    formats: Vec<String>,
    jobs: Vec<String>,
    help: bool,
}

impl Options {
    fn set(&mut self, name: &str, value: String, on: bool) {
        match name {
            "cfg" => self.cfg = Some(value),
            "s|sgbd" => self.sgbd = value,
            "p|port" => self.port = value,
            "o|out" => self.out = value,
            "a|append" => self.append = on,
            "ifh" => self.ifh = value,
            "store" => self.store = on,
            "c|compare" => self.compare = on,
            "alltypes" => self.all_types = on,
            "continue" => self.go_on = on,
            "hidelastrespbyte" => self.hide_last = on,
            "f|format" => self.formats.push(value),
            "j|job" => self.jobs.push(value),
            "h|help" => self.help = on,
            _ => {}
        }
    }

    /// The rules of `Mono.Options`: `-x`, `--x`, `/x`, `=` or `:` before the value or the value as next
    /// argument, `x+`/`x-` for switches, bundled single letters.  Anything unknown is ignored.
    fn parse(args: impl Iterator<Item = String>) -> Result<Self, String> {
        let find = |name: &str| OPTIONS.iter().find(|o| o.0.split('|').any(|n| n == name));
        let mut r = Options::default();
        let mut args = args.peekable();
        while let Some(arg) = args.next() {
            if arg == "--" {
                break;
            }
            let Some((flag, body)) = ["--", "-", "/"]
                .iter()
                .find_map(|f| Some((*f, arg.strip_prefix(f)?)))
            else {
                continue;
            };
            let (name, value) = match body.find([':', '=']) {
                Some(i) if i > 0 => (&body[..i], Some(body[i + 1..].to_string())),
                _ => (body, None),
            };
            if let Some(&(key, takes_value, _)) = find(name) {
                let value = match (takes_value, value) {
                    (true, None) => args
                        .next()
                        .ok_or(format!("Missing required value for option '{flag}{name}'."))?,
                    (_, v) => v.unwrap_or_default(),
                };
                r.set(key, value, true);
            } else if let Some(&(key, false, _)) = name.strip_suffix(['+', '-']).and_then(find) {
                r.set(key, String::new(), name.ends_with('+'));
            } else if flag == "-" {
                for (i, c) in body.char_indices() {
                    let Some(&(key, takes_value, _)) = find(&c.to_string()) else {
                        if i == 0 {
                            break;
                        }
                        return Err(format!(
                            "Cannot use unregistered option '{c}' in bundle '{arg}'."
                        ));
                    };
                    if takes_value {
                        let rest = &body[i + c.len_utf8()..];
                        let value = if rest.is_empty() {
                            args.next()
                        } else {
                            Some(rest.to_string())
                        };
                        r.set(
                            key,
                            value.ok_or(format!("Missing required value for option '-{c}'."))?,
                            true,
                        );
                        break;
                    }
                    r.set(key, String::new(), true);
                }
            }
        }
        Ok(r)
    }
}

fn show_help() {
    println!("Usage: ediabastest [OPTIONS]\nEDIABAS simulator\n\nOptions:");
    for (names, takes_value, text) in OPTIONS {
        let names: Vec<String> = names
            .split('|')
            .map(|n| {
                if n.len() == 1 {
                    format!("-{n}")
                } else {
                    format!("--{n}")
                }
            })
            .collect();
        println!(
            "  {:<27}{text}",
            names.join(", ") + if takes_value { "=VALUE" } else { "" }
        );
    }
}

#[derive(Clone)]
struct Output(Arc<Mutex<Box<dyn Write + Send>>>, bool);

impl Output {
    fn writer(&self) -> MutexGuard<'_, Box<dyn Write + Send>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn line(&self, text: &str) {
        let mut data = if self.1 {
            cp1252_encode(text)
        } else {
            text.as_bytes().to_vec()
        };
        data.extend_from_slice(if cfg!(windows) { b"\r\n" } else { b"\n" });
        let _ = self.writer().write_all(&data);
    }
}

/// Order of the .NET default string comparison for result names: punctuation, digits, letters, and
/// lower before upper case only if nothing else differs.  Other characters follow by code point.
fn compare_names(a: &str, b: &str) -> Ordering {
    const PUNCTUATION: &str = "_-,;:!?.'\"()[]{}@*/\\&#%`^+<=>|~$";
    let key = |c: char| match PUNCTUATION.find(c) {
        _ if c.is_whitespace() => (0, 0),
        Some(i) => (1, i as u32),
        None if c.is_ascii_digit() => (2, c as u32),
        None => (3, c.to_lowercase().next().unwrap_or(c) as u32),
    };
    a.chars().map(key).cmp(b.chars().map(key)).then_with(|| {
        let case = |s: &str| s.chars().map(char::is_uppercase).collect::<Vec<_>>();
        case(a).cmp(&case(b))
    })
}

fn all_types(r: &ResultData) -> String {
    let cast = FloatCast::default();
    let (v, float) = match r.data {
        Value::Int(v) => (v, format_f64(v as f64)),
        Value::Float(f) => (cast.to_i64(f), format_f64(f)),
        _ => return String::new(),
    };
    let last = match (r.res_type, &r.data) {
        (ResultType::Q | ResultType::LL, _) => format!("{} {v}", v as u64),
        (ResultType::D, Value::Int(_)) => format!("{0} {0}", v as u32),
        _ => format!("{} {}", v as i32, v as u32),
    };
    format!(
        " ALL:  {} {} {} {} {} {} {float} {last}",
        v as i8, v as u8, v as i16, v as u16, v as i32, v as u32
    )
}

fn print_results(out: &Output, o: &Options, sets: Option<&[ResultSet]>) {
    let Some(sets) = sets else { return };
    if let Some(ResultData {
        data: Value::Str(v),
        ..
    }) = sets.first().and_then(|s| s.get("VARIANTE"))
    {
        out.line(&format!("Variant: {v}"));
    }
    for (i, set) in sets.iter().enumerate() {
        out.line(&format!("DATASET: {i}"));
        let mut entries: Vec<_> = set.iter().collect();
        entries.sort_by(|a, b| compare_names(a.0, b.0));
        for (_, r) in entries {
            let mut text = match &r.data {
                Value::Str(s) => s.clone(),
                Value::Float(f) => format!("R: {}", format_custom(*f, 6, None)),
                Value::Bin(b) => {
                    let hide = o.hide_last && eq_ignore_case(&r.name, "_TEL_ANTWORT");
                    b[..b.len() - (hide && !b.is_empty()) as usize]
                        .iter()
                        .map(|b| format!("{b:02X} "))
                        .collect()
                }
                Value::Int(v) => match r.res_type {
                    ResultType::B => format!("B: {v} 0x{:02X}", *v as u8),
                    ResultType::C => format!("C: {v} 0x{:02X}", *v as u8),
                    ResultType::W => format!("W: {v} 0x{:04X}", *v as u16),
                    ResultType::I => format!("I: {v} 0x{:04X}", *v as u16),
                    ResultType::D => format!("D: {v} 0x{:08X}", *v as u32),
                    ResultType::L => format!("L: {v} 0x{:08X}", *v as u32),
                    ResultType::Q => format!("QW: {v} 0x{:016X}", *v as u64),
                    ResultType::LL => format!("L: {v} 0x{:016X}", *v as u64),
                    _ => "?".into(),
                },
            };
            if o.all_types {
                text += &all_types(r);
            }
            for f in &o.formats {
                if let Some((name, format)) = f.split_once('=') {
                    if eq_ignore_case(name, &r.name) {
                        if let Some(s) = format_result(r, format, FloatCast::default()) {
                            text += &format!(" F({format}): '{s}'");
                        }
                    }
                }
            }
            out.line(&format!("{}: {text}", r.name));
        }
    }
    out.line("");
}

/// Returns `false` if the program has to end with exit code 1.
fn run(o: &mut Options, out: &Output) -> ediabas::Result<bool> {
    let stop = |text: &str| {
        out.line(text);
        Ok(false)
    };
    if o.sgbd.is_empty() {
        return stop("No sgbd file specified");
    }
    if o.jobs.is_empty() {
        return stop("No jobs specified");
    }
    out.line(&format!("API Version: {}", ediabas::EDIABAS_VERSION));

    let mut ed = Ediabas::new(&Environment::new(), o.cfg.as_deref());
    if o.ifh.is_empty() {
        o.ifh = ed.config("Interface").unwrap_or_default().to_string();
    }
    let Some(interface) = iface::from_name(if o.ifh.is_empty() { "STD:OBD" } else { &o.ifh })
    else {
        return stop("Interface not valid");
    };
    ed.set_interface(interface)?;

    let to = out.clone();
    ed.on_progress(move |percent, info| {
        let mut text = if percent >= 0 {
            format!("{percent:3}% ")
        } else {
            String::new()
        };
        if !info.is_empty() {
            text += &format!("'{info}'");
        }
        if !text.is_empty() {
            to.line(&format!("Progress: {text}"));
        }
    });
    let error_printed = Arc::new(AtomicBool::new(false));
    let (to, printed) = (out.clone(), error_printed.clone());
    ed.on_error(move |e: ErrorCode| {
        if !printed.swap(true, Relaxed) {
            to.line(&format!("Error occured: 0x{:08X} {}", e.0, e.description()));
        }
    });
    if !o.port.is_empty() {
        if let Some(i) = ed.interface_mut() {
            i.set_connection(&o.port);
        }
    }
    ed.set_config("EcuPath", Some(names::dir_name(&o.sgbd)))?;

    let mut stored: Vec<Option<Vec<ResultSet>>> = Vec::new();
    for job in &o.jobs {
        if job.is_empty() {
            return stop("Empty job string");
        }
        error_printed.store(false, Relaxed);
        ed.set_arg_binary(&[])?;
        ed.set_arg_binary_std(&[])?;
        ed.set_results_requests("")?;
        let parts: Vec<&str> = job.split('#').collect();
        if parts[0].is_empty() {
            return stop("Empty job name");
        }
        if let Some(a) = parts.get(1) {
            match a.strip_prefix('|') {
                Some(h) => ed.set_arg_binary(&format::hex_to_bytes(h))?,
                None => ed.set_arg_string(a)?,
            }
        }
        if let Some(r) = parts.get(2) {
            ed.set_results_requests(r)?;
        }
        if let Some(a) = parts.get(3) {
            match a.strip_prefix('|') {
                Some(h) => ed.set_arg_binary_std(&format::hex_to_bytes(h))?,
                None => ed.set_arg_string_std(a)?,
            }
        }
        let sgbd = parts.get(4).copied().unwrap_or(&o.sgbd);
        out.line(&format!("JOB: {}", parts[0]));
        if let Err(e) = ed.resolve_sgbd_file(names::file_stem(sgbd)) {
            if !o.compare {
                out.line(&format!("ResolveSgbdFile failed: {e}"));
            }
            return Ok(false);
        }
        if let Err(e) = ed.execute_job(parts[0]) {
            if !o.compare || ed.error_code_last() == ErrorCode::NONE {
                out.line(&format!("Job execution failed: {e}"));
            }
            if e.is_ediabas() && o.go_on {
                continue;
            }
            return Ok(false);
        }
        if o.store {
            stored.push(ed.result_sets().map(<[ResultSet]>::to_vec));
        } else {
            print_results(out, o, ed.result_sets());
        }
    }
    for sets in &stored {
        print_results(out, o, sets.as_deref());
    }
    Ok(true)
}

fn main() -> ExitCode {
    let mut o = match Options::parse(std::env::args().skip(1)) {
        Ok(o) => o,
        Err(e) => {
            println!("ediabastest: {e}\nTry `ediabastest --help' for more information.");
            return ExitCode::FAILURE;
        }
    };
    if o.help {
        show_help();
        return ExitCode::SUCCESS;
    }
    let writer: Box<dyn Write + Send> = if o.out.is_empty() {
        Box::new(std::io::stdout())
    } else {
        match File::options()
            .create(true)
            .write(true)
            .append(o.append)
            .truncate(!o.append)
            .open(&o.out)
        {
            Ok(f) => Box::new(BufWriter::new(f)),
            Err(e) => {
                eprintln!("{}: {e}", o.out);
                return ExitCode::FAILURE;
            }
        }
    };
    let out = Output(Arc::new(Mutex::new(writer)), !o.out.is_empty());
    let ok = run(&mut o, &out).unwrap_or_else(|e| {
        out.line(&e.to_string());
        false
    });
    let written = out.writer().flush().is_ok();
    if ok && written {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

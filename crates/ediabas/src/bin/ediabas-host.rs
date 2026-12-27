//! Rust twin of `oracle/OracleHost`: reads the same requests, prints the same lines.

use ediabas::dotnet::{self, FloatCast};
use ediabas::error::Result as EdResult;
use ediabas::iface::obd::{Kind, LineFeatures, ObdInterface};
use ediabas::simfile::{SimAddr, SimFile};
use ediabas::{
    format, format_result, iface, names, Ediabas, Environment, ResultData, ResultType, Value,
};
use std::io::{BufRead, Write};
use std::sync::{
    atomic::{AtomicU64, Ordering::Relaxed},
    Arc, Mutex,
};

fn esc(s: &str) -> String {
    let mut o = String::from("\"");
    for u in s.encode_utf16() {
        match u8::try_from(u) {
            Ok(b) if (32..127).contains(&b) && b != b'\\' && b != b'"' => o.push(b as char),
            _ => o.push_str(&format!("\\u{u:04X}")),
        }
    }
    o.push('"');
    o
}

fn unesc(s: &str) -> String {
    let u: Vec<u16> = s.encode_utf16().collect();
    let mut o = Vec::new();
    let mut i = 0;
    while i < u.len() {
        if u[i] == b'\\' as u16 && i + 5 < u.len() && u[i + 1] == b'u' as u16 {
            let h = String::from_utf16_lossy(&u[i + 2..i + 6]);
            o.push(u16::from_str_radix(&h, 16).unwrap_or(0));
            i += 6;
        } else {
            o.push(u[i]);
            i += 1;
        }
    }
    String::from_utf16_lossy(&o)
}

fn bits(s: &str) -> f64 {
    f64::from_bits(u64::from_str_radix(s, 16).unwrap_or(0))
}

fn net_bool(b: bool) -> &'static str {
    if b {
        "True"
    } else {
        "False"
    }
}

fn num(line: &str) -> String {
    let w: Vec<&str> = line.split('\t').collect();
    match w[0] {
        "fmt" => dotnet::format_f64(bits(w[1])),
        "cust" => {
            let (mant, exp) = match w[2].find(['E', 'e']) {
                Some(i) => (&w[2][..i], w[2][i..].chars().next()),
                None => (w[2], None),
            };
            dotnet::format_custom(bits(w[1]), mant.len().saturating_sub(2), exp)
        }
        "parse" => {
            let (v, ok) = format::string_to_float(&unesc(w[1]));
            format!("{:016X} {}", v.to_bits(), net_bool(ok))
        }
        "val" => {
            let (v, ok) = format::string_to_value(&unesc(w[1]));
            format!("{v} {}", net_bool(ok))
        }
        "hex" => format::hex_to_bytes(&unesc(w[1]))
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join("-"),
        "round" => match format::round_significant(bits(w[1]), w[2].parse().unwrap_or(0)) {
            Ok(v) => format!("{:016X}", v.to_bits()),
            Err(e) => format!("EX {e}"),
        },
        "cast" => {
            let d = bits(w[1]);
            let c = FloatCast::Saturating;
            let i = c.to_i32(d);
            format!(
                "{} {} {} {} {} {} {} {}",
                i as i8,
                i as u8,
                i as i16,
                i as u16,
                i,
                c.to_u32(d),
                c.to_i64(d),
                d as u64
            )
        }
        "res" => {
            let v = match w[1] {
                "i" => Value::Int(w[2].parse().unwrap_or(0)),
                "d" => Value::Float(bits(w[2])),
                "s" => Value::Str(unesc(w[2])),
                _ => Value::Bin(vec![]),
            };
            format_result(
                &ResultData::new(ResultType::L, "X", v),
                &unesc(w[3]),
                FloatCast::Saturating,
            )
            .map_or("<null>".into(), |s| esc(&s))
        }
        "iniint" => dotnet::parse_int_any(&unesc(w[1])).unwrap_or(0).to_string(),
        "enc" => {
            let key = unesc(w[2]);
            let e = names::encode_file_name(&unesc(w[1]), &key);
            format!("{e} {}", esc(&names::decode_file_name(&e, &key)))
        }
        _ => "?".into(),
    }
}

/// The output of a case
#[derive(Clone, Default)]
struct Out(Arc<Mutex<String>>);

impl Out {
    fn say(&self, line: &str) {
        let mut o = self.0.lock().expect("output");
        o.push_str(line);
        o.push('\n');
    }
}

fn dump(ed: &Ediabas, out: &Out) {
    let Some(sets) = ed.result_sets() else {
        out.say("SETS <null>");
        return;
    };
    out.say(&format!("SETS {}", sets.len()));
    for (i, set) in sets.iter().enumerate() {
        for (k, r) in set {
            let v = match &r.data {
                Value::Int(v) => format!("I{v}"),
                Value::Float(v) => format!("F{:016X}", v.to_bits()),
                Value::Str(v) => format!("S{}", esc(v)),
                Value::Bin(v) => format!(
                    "Y{}",
                    v.iter().map(|b| format!("{b:02X}")).collect::<String>()
                ),
            };
            out.say(&format!(
                "R {i} {} {} {} {v}",
                esc(k),
                esc(&r.name),
                r.res_type
            ));
        }
    }
}

fn set_args(ed: &mut Ediabas, p: &[&str]) -> EdResult<()> {
    ed.set_results_requests("")?;
    if let Some(a) = p.get(1) {
        match a.strip_prefix('|') {
            Some(h) => ed.set_arg_binary(&format::hex_to_bytes(h))?,
            None => ed.set_arg_string(a)?,
        }
    }
    if let Some(r) = p.get(2) {
        ed.set_results_requests(r)?;
    }
    if let Some(a) = p.get(3) {
        match a.strip_prefix('|') {
            Some(h) => ed.set_arg_binary_std(&format::hex_to_bytes(h))?,
            None => ed.set_arg_string_std(a)?,
        }
    }
    Ok(())
}

fn run_case(env: &Environment, w: &[String], out: &Out) -> EdResult<()> {
    let max: u64 = w[3].parse().unwrap_or(0);
    let mut ed = Ediabas::new(env, Some(&w[1]));
    let plain = std::env::var("KLINE_PLAIN").is_ok_and(|v| v == "1");
    let kind = [
        ("STD:OBD", Kind::Obd),
        ("EDIC", Kind::Edic),
        ("ADS", Kind::Ads),
    ]
    .iter()
    .find(|k| k.0 == w[2]);
    if let (true, Some(k)) = (plain, kind) {
        // K-line adapter without own intelligence
        let mut i = ObdInterface::new(k.1);
        i.set_line_features(LineFeatures {
            auto_baud_rate: false,
            auto_kwp1281: false,
            ..Default::default()
        });
        ed.set_interface(Box::new(i))?;
    } else if let Some(i) = iface::from_name(&w[2]) {
        ed.set_interface(i)?;
    }
    ed.no_init_for_vjobs = w[4] == "1";
    let o = out.clone();
    ed.on_error(move |e| o.say(&format!("EVT error {}", e.0)));
    let o = out.clone();
    ed.on_progress(move |p, t| o.say(&format!("EVT progress {p} {}", esc(t))));
    if std::env::var_os("HOST_REPORT_SLEEP").is_some() {
        let name = w[0].clone();
        ed.set_sleep(move |d| eprintln!("SLEEP {name} {}", d.as_millis()));
    }
    let steps = Arc::new(AtomicU64::new(0));
    let s = steps.clone();
    ed.on_abort(move || s.fetch_add(1, Relaxed) >= max);
    ed.set_config("EcuPath", Some(names::dir_name(&w[5])))?;
    for job in &w[6..] {
        if let Some(ms) = job.strip_prefix('!').and_then(|t| t.parse().ok()) {
            std::thread::sleep(std::time::Duration::from_millis(ms));
            continue;
        }
        steps.store(0, Relaxed);
        let p: Vec<&str> = job.split('#').collect();
        out.say(&format!("JOB {}", esc(job)));
        set_args(&mut ed, &p)?;
        let sgbd = p.get(4).copied().unwrap_or(&w[5]);
        if let Err(e) = ed.resolve_sgbd_file(names::file_stem(sgbd)) {
            out.say(&format!("RESOLVE-EX {}", esc(&e.to_string())));
        }
        if let Err(e) = ed.execute_job(p[0]) {
            out.say(&format!(
                "JOB-EX {} {}",
                net_bool(e.is_ediabas()),
                esc(&e.to_string())
            ));
        }
        out.say(&format!(
            "LAST {} {} {} {}",
            ed.error_code_last().0,
            esc(ed.sgbd_file_name()),
            esc(ed.group_name()),
            esc(ed.family_name())
        ));
        dump(&ed, out);
    }
    Ok(())
}

/// The environment outlives the case like the static objects of the original, which only clears the
/// shared memory with the last instance.
fn run(env: &Environment, line: &str) -> String {
    let w: Vec<String> = line.split('\t').map(unesc).collect();
    let out = Out::default();
    let r = run_case(env, &w, &out);
    env.clear_shared_memory();
    if let Err(e) = r {
        out.say(&format!("CASE-EX {}", esc(&e.to_string())));
    }
    let o = std::mem::take(&mut *out.0.lock().expect("output"));
    format!("CASE {}\n{o}END", w[0])
}

/// `file <path>` | `req <hex> <ecu> <wake>` | `key <ecu> <wake>`, tab separated, `-` is "no address"
fn sim(line: &str, file: &mut Option<SimFile>) -> String {
    let w: Vec<&str> = line.split('\t').collect();
    if w[0] == "file" {
        let f = SimFile::load(w[1]).expect("simulation file");
        let valid = if f.valid { "True" } else { "False" };
        let r = format!(
            "{valid} {} {} {} {} {} {}",
            f.ubat_volt,
            f.ubat_current,
            f.ubat_history,
            f.ignition_volt,
            f.ignition_current,
            f.ignition_history
        );
        *file = Some(f);
        return r;
    }
    let f = file.as_mut().expect("no file");
    let addr = |i: usize| SimAddr {
        ecu: w[i].parse().ok(),
        wake: w[i + 1].parse().ok(),
    };
    let answer = if w[0] == "req" {
        let request: Vec<u8> = (0..w[1].len() / 2)
            .map(|i| u8::from_str_radix(&w[1][2 * i..2 * i + 2], 16).unwrap())
            .collect();
        f.response(&request, addr(2))
    } else {
        f.keybytes(addr(1))
    };
    match answer {
        Ok(None) => "null".into(),
        Ok(Some(d)) => d.iter().map(|b| format!("{b:02X}")).collect(),
        Err(e) => format!("EX {e}"),
    }
}

fn main() {
    let mode = std::env::args().nth(1).unwrap_or_default();
    let stdin = std::io::stdin().lock();
    let mut out = std::io::BufWriter::new(std::io::stdout().lock());
    let mut sim_file = None;
    let env = Environment::new();
    for line in stdin.lines().map_while(Result::ok) {
        let answer = match mode.as_str() {
            "num" => num(&line),
            "run" => run(&env, &line),
            "sim" => sim(&line, &mut sim_file),
            _ => "usage: ediabas-host num|run|sim".into(),
        };
        let _ = writeln!(out, "{answer}");
        if mode == "run" {
            let _ = out.flush();
        }
    }
}

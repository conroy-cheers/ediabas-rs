//! The typed layer with a small SGBD and its simulation (`tools/make_fixture.py`).

use ediabas::iface::obd::LineFeatures;
use ediabas::iface::s29::CertificateSource;
use ediabas::{
    Builder, Ediabas, Error, ErrorCode, FileError, Interface, Port, Request, Result, ResultError,
    ResultType,
};

const DATA: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data");

fn builder() -> Builder {
    Ediabas::builder().ecu_path(DATA).simulation(DATA)
}

#[test]
fn reads_typed_values() -> Result<()> {
    let mut ed = builder().build()?;
    let mut ecu = ed.load("fixture")?;
    let r = ecu.job("VALUES").run()?;
    assert_eq!(r.get::<u8>("byte")?, 200);
    assert_eq!(r.get::<i32>("BYTE")?, 200);
    assert_eq!(r.get::<i8>("CHAR")?, -2);
    assert_eq!(r.get::<u32>("DWORD")?, u32::MAX);
    assert_eq!(r.get::<i64>("LONG")?, -1);
    assert_eq!(r.get::<f64>("REAL")?, 1.5);
    assert_eq!(r.get::<&str>("TEXT")?, "äbc");
    assert_eq!(r.get::<String>("TEXT")?, "äbc");
    let system = r.system().expect("system results");
    assert_eq!(system.get::<&str>("JOBNAME")?, "VALUES");
    Ok(())
}

#[test]
fn explains_unreadable_values() -> Result<()> {
    let mut ed = builder().build()?;
    let mut ecu = ed.load("fixture")?;
    let r = ecu.job("VALUES").run()?;
    assert_eq!(
        r.get::<i8>("NIX"),
        Err(ResultError::Missing("NIX".to_string()))
    );
    let e = r.get::<i8>("BYTE").unwrap_err();
    assert_eq!(e.to_string(), "Result 'BYTE' (TypeB) does not fit into i8");
    assert!(r.get::<u32>("LONG").is_err());
    assert!(r.get::<f64>("BYTE").is_err());
    assert!(matches!(
        r.get::<&[u8]>("TEXT"),
        Err(ResultError::Type {
            found: ResultType::S,
            ..
        })
    ));
    Ok(())
}

#[test]
fn passes_arguments() -> Result<()> {
    let mut ed = builder().build()?;
    let mut ecu = ed.load("fixture")?;
    let r = ecu.job("ECHO").arg("ä").arg(12).run()?;
    assert_eq!(r.get::<&[u8]>("DATA")?, b"\xe4;12");
    let r = ecu.job("ECHO").binary_arg([0, 59, 255]).run()?;
    assert_eq!(r.get::<Vec<u8>>("DATA")?, [0, 59, 255]);
    let r = ecu.job("ECHO").run()?;
    assert_eq!(r.get::<&[u8]>("DATA")?, b"");
    assert!(ecu.job("ECHO").arg("a;b").run().is_err());
    Ok(())
}

#[test]
fn requests_apply_to_one_job() -> Result<()> {
    let mut ed = builder().build()?;
    let mut ecu = ed.load("fixture")?;
    let r = ecu.job("WANTED").result("b").run()?;
    assert!(r.get::<u8>("A").is_err());
    assert_eq!(r.get::<u8>("B")?, 2);
    let r = ecu.job("WANTED").run()?;
    assert_eq!((r.get::<u8>("A")?, r.get::<u8>("B")?), (1, 2));
    assert!(ecu.job("WANTED").result("A;B").run().is_err());
    Ok(())
}

#[test]
fn separates_result_sets() -> Result<()> {
    let mut ed = builder().build()?;
    let mut ecu = ed.load("fixture")?;
    let r = ecu.job("SETS").run()?;
    let n: Vec<u8> = r.sets().map(|s| s.get("N")).collect::<Result<_, _>>()?;
    assert_eq!(n, [1, 2]);
    assert_eq!(r.get::<u8>("LAST")?, 1);
    let names = |i| r.sets().nth(i).map(|s| s.iter().count());
    assert_eq!((names(0), names(1), names(2)), (Some(1), Some(2), None));
    Ok(())
}

#[test]
fn talks_to_the_simulation() -> Result<()> {
    let mut ed = builder().build()?;
    let mut ecu = ed.load("fixture")?;
    let request = [0x83, 0x12, 0xF1, 0x22, 0x10, 0x00];
    let r = ecu.job("SEND").binary_arg(request).run()?;
    let answer: &[u8] = r.get("ANSWER")?;
    assert_eq!(answer[..7], [0x84, 0xF1, 0x12, 0x62, 0x10, 0x00, 0x2A]);
    let e = ecu.job("SEND").binary_arg([0x01]).run().unwrap_err();
    assert_eq!(e.code(), Some(ErrorCode::ifh(9)));
    Ok(())
}

#[test]
fn translates_settings() -> Result<()> {
    let port = |p| -> Result<Option<String>> {
        let ed = builder().interface(Interface::Obd(p)).build()?;
        Ok(ed.config("ObdComPort").map(String::from))
    };
    let text = |s: &str| Some(s.to_string());
    assert_eq!(port(Port::Configured)?, None);
    assert_eq!(port(Port::Serial("COM3".into()))?, text("COM3"));
    assert_eq!(
        port(Port::Bluetooth("/dev/rfcomm0".into()))?,
        text("BLUETOOTH:/dev/rfcomm0")
    );
    assert_eq!(
        port(Port::DeepObdWifi(text("10.0.0.1:23")))?,
        text("DEEPOBDWIFI:10.0.0.1:23")
    );
    assert_eq!(
        port(Port::Elm327Wifi(text("10.0.0.1")))?,
        text("ELM327WIFI:10.0.0.1")
    );
    assert_eq!(port(Port::DeepObdWifi(None))?, text("DEEPOBDWIFI"));
    assert_eq!(port(Port::Elm327Wifi(None))?, text("ELM327WIFI"));
    let name = |i| -> Result<Option<String>> {
        let ed = builder().interface(i).config("RetryComm", "0").build()?;
        assert_eq!(ed.config("RetryComm"), Some("0"));
        Ok(ed.config("Interface").map(String::from))
    };
    assert_eq!(name(Interface::default())?, text("STD:OBD"));
    assert_eq!(name(Interface::Edic(Port::Configured))?, text("EDIC"));
    assert_eq!(name(Interface::Ads(Port::Configured))?, text("ADS"));
    assert_eq!(name(Interface::Enet(None))?, text("ENET"));
    let enet = Interface::Enet(text("10.0.0.2"));
    let ed = builder().interface(enet.clone()).build()?;
    assert_eq!(ed.config("EnetRemoteHost"), Some("10.0.0.2"));
    let wrong = builder()
        .certificate_source(CertificateSource::new(|_| None))
        .build();
    assert!(wrong.is_err());
    let wrong = builder()
        .interface(enet)
        .line_features(LineFeatures::default());
    assert!(wrong.build().is_err());
    Ok(())
}

#[test]
fn moves_between_threads() -> Result<()> {
    let mut ed = builder().build()?;
    let r = std::thread::spawn(move || Ok(ed.load("fixture")?.job("VALUES").run()?.get("BYTE")?));
    let byte: Result<u8> = r.join().expect("thread");
    assert_eq!(byte?, 200);
    Ok(())
}

#[test]
fn results_outlive_the_instance() -> Result<()> {
    let mut ed = builder().build()?;
    let results = ed.load("fixture")?.job("VALUES").run()?;
    drop(ed);
    assert_eq!(results.get::<&str>("TEXT")?, "äbc");
    Ok(())
}

#[test]
fn reads_the_text_form_of_a_request() -> Result<()> {
    let r: Request = "ECHO#a;b#x;Y#|0A0B".parse()?;
    let mut expected = Request::new("ECHO");
    expected.args = ediabas::Args::Text(vec!["a".into(), "b".into()]);
    expected.results = vec!["X".into(), "Y".into()];
    expected.standard_args = ediabas::Args::Binary(vec![10, 11]);
    assert_eq!(r, expected);
    assert!("ECHO##x;X".parse::<Request>().is_err());
    Ok(())
}

#[test]
fn looks_into_the_program() -> Result<()> {
    let mut ed = builder().build()?;
    let mut ecu = ed.load("fixture")?;
    assert_eq!((ecu.has_job("values")?, ecu.has_job("NIX")?), (true, false));
    assert_eq!(ecu.table("NIX")?, None);
    assert!(ecu.job("NIX").run().is_err());
    assert_eq!(ecu.last_error(), ErrorCode::sys(8));
    Ok(())
}

#[test]
fn says_what_is_wrong() {
    let mut ed = builder().build().unwrap();
    let file_error = |r: Result<_>| match r {
        Err(Error::File { path, kind }) => (path, kind),
        _ => panic!("no file error"),
    };
    let (path, kind) = file_error(ed.load("missing").map(drop));
    assert!(path.ends_with("missing"), "{path}");
    assert_eq!(kind, FileError::NotFound);

    // a file that ends in the header
    let dir = std::env::temp_dir().join(format!("ediabas-api-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("short.prg"), [1; 0x20]).unwrap();
    let mut ed = Ediabas::builder().ecu_path(&dir).build().unwrap();
    let mut ecu = ed.load("short").unwrap();
    let (_, kind) = file_error(ecu.job("X").run().map(drop));
    std::fs::remove_dir_all(&dir).unwrap();
    assert_eq!(kind, FileError::Truncated);
}

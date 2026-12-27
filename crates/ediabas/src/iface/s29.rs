//! Certificates and messages of the authentication with service 29: `EdSec4Diag` and the functions
//! of `EdInterfaceEnet` that belong to it.
//!
//! The key of this computer is kept in a PKCS #12 file in the certificate directory and is created
//! when it is missing.  An authority has to issue a certificate for it, which allows access to one
//! vehicle; that can be requested with the JSON files, or by a function of the application.

use super::pki::{self, chain_ca, Cert, Hash, Key};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

/// Password of the key files, `EdiabasPkcs12KeyPwd`.  It is no secret: it is the same everywhere.
const PASSWORD: &str = "h7#U;~mo9-IrI2<P8sAfx{mW@B#;R}g[s\"*qs)cV\\.9`WU^_@F";
const PROOF_PREFIX: &[u8] = b"S29UNIPOO";
const REQUEST_PROFILE: &str = "crp_M2M_3rdParty_4_CUST_ReadWriteControl";
const NEW_LINE: &str = if cfg!(windows) { "\r\n" } else { "\n" };

type Log<'a> = &'a mut dyn FnMut(String);

/// What a certificate is needed for, see [`CertificateSource`]
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct CertificateRequest<'a> {
    /// Vehicle identification number, empty if the vehicle did not tell it
    pub vin: &'a str,
    /// Public key of this computer (`SubjectPublicKeyInfo` in DER form)
    pub public_key: &'a [u8],
    /// The trusted certificates (DER)
    pub trusted: &'a [&'a [u8]],
    /// Setting `SslSecurityPath`
    pub trusted_path: &'a Path,
    /// Directory of the certificates for the authentication
    pub certificate_path: &'a Path,
}

/// Certificates supplied by a [`CertificateSource`]
#[derive(Clone, Default)]
pub struct Credentials {
    /// At least two certificates (DER), starting with the one for the key
    pub chain: Vec<Vec<u8>>,
    /// PKCS #8 key on the curve P-384 which belongs to the first certificate; `None` stands for the
    /// key of this computer.
    pub private_key: Option<Vec<u8>>,
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credentials")
            .field("chain", &self.chain.len())
            .field("private_key", &self.private_key.as_ref().map(|_| ".."))
            .finish()
    }
}

type Source = dyn Fn(&CertificateRequest<'_>) -> Option<Credentials> + Send + Sync;

/// `GenS29CertDelegate`: issues certificates while a connection is made
#[derive(Clone)]
pub struct CertificateSource(Arc<Source>);

impl CertificateSource {
    /// The function returns `None` if there are no certificates for the vehicle.
    pub fn new(
        f: impl Fn(&CertificateRequest<'_>) -> Option<Credentials> + Send + Sync + 'static,
    ) -> Self {
        CertificateSource(Arc::new(f))
    }
}

impl std::fmt::Debug for CertificateSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CertificateSource(..)")
    }
}

/// Directories for the authentication, empty if they are not set
#[derive(Clone, Debug, Default)]
pub(super) struct Paths {
    pub trusted: String,
    pub certificates: String,
    pub select: String,
    pub json_request: String,
    pub json_response: String,
}

impl Paths {
    /// Setting `SslSecurityPath`, which also decides where the certificates are looked for
    pub fn set_trusted(&mut self, path: String) {
        let full = std::path::absolute(&path).ok().filter(|p| p.is_dir());
        if let Some(parent) = full.as_deref().and_then(Path::parent) {
            let certificates = parent.join("S29").join("Certificates");
            if certificates.is_dir() {
                self.certificates = certificates.to_string_lossy().into_owned();
            }
        }
        self.trusted = path;
    }
}

/// `S29SelectCert` with the key that belongs to it
pub(super) struct Identity {
    pub chain: Vec<Cert>,
    pub key: Key,
}

fn is_dir(path: &str) -> bool {
    !path.is_empty() && Path::new(path).is_dir()
}

/// All files of a directory; those of its subdirectories follow.
fn files_below(path: &Path) -> std::io::Result<Vec<PathBuf>> {
    let mut files = Vec::new();
    let mut dirs = vec![path.to_path_buf()];
    while !dirs.is_empty() {
        for entry in fs::read_dir(dirs.remove(0))? {
            let path = entry?.path();
            if path.is_dir() {
                dirs.push(path);
            } else {
                files.push(path);
            }
        }
    }
    Ok(files)
}

/// `GetTrustedCAs`: files with a number as extension, like in a directory for OpenSSL
pub(super) fn trusted_certs(path: &str, log: Log<'_>) -> Option<Vec<Cert>> {
    if !is_dir(path) {
        return None;
    }
    let files = match files_below(Path::new(path)) {
        Ok(f) => f,
        Err(e) => {
            log(format!("GetTrustedCAs exception: '{e}'"));
            return None;
        }
    };
    let mut certs = Vec::new();
    for file in files {
        let numbered = file
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| !e.is_empty() && e.chars().all(|c| c.is_ascii_digit()));
        if !numbered {
            continue;
        }
        match fs::read(&file)
            .map_err(|e| e.to_string())
            .and_then(|d| Cert::from_file(&d))
        {
            Ok(c) => certs.push(c),
            Err(e) => log(format!(
                "GetTrustedCAs File '{}', Exception: '{e}'",
                file.display()
            )),
        }
    }
    log(format!("GetTrustedCAs CA certs: {}", certs.len()));
    for c in &certs {
        log(format!("LoadS29Cert root cert: '{}'", c.subject()));
    }
    (!certs.is_empty()).then_some(certs)
}

/// `Environment.MachineName`
fn machine_name() -> String {
    let name = if cfg!(windows) {
        std::env::var("COMPUTERNAME").ok()
    } else {
        fs::read_to_string("/proc/sys/kernel/hostname")
            .ok()
            .or_else(|| std::env::var("HOSTNAME").ok())
            .or_else(|| {
                let out = std::process::Command::new("hostname").output().ok()?;
                String::from_utf8(out.stdout).ok()
            })
    };
    let name = name.unwrap_or_default();
    match name.trim().split('.').next() {
        Some(n) if !n.is_empty() => n.to_string(),
        _ => "LocalMachine".into(),
    }
}

/// `CreateS29Certs`: the key of this computer, which is created if necessary.  The outer value is
/// `None` if there is no directory for it, the inner one if the key could not be created.
pub(super) fn machine_key(path: &str, log: Log<'_>) -> Option<Option<Key>> {
    if !is_dir(path) {
        return None;
    }
    let base = Path::new(path);
    let name = machine_name();
    let private = base.join(format!("{name}.p12"));
    let public = base.join(format!("{name}_public.pem"));
    for _ in 0..2 {
        if let Some(key) = load_machine_key(&private, &public, log) {
            return Some(Some(key));
        }
        if let Err(e) = create_machine_key(&private, &public) {
            log(format!(
                "GetS29Certs Generate private key file failed: '{}': {e}",
                private.display()
            ));
            return Some(None);
        }
    }
    Some(load_machine_key(&private, &public, log))
}

fn load_machine_key(private: &Path, public: &Path, log: Log<'_>) -> Option<Key> {
    let data = fs::read(private).ok()?;
    let Some((key, _)) = pki::load_pkcs12(&data, PASSWORD) else {
        log(format!(
            "GetS29Certs Load private cert failed: '{}'",
            private.display()
        ));
        return None;
    };
    let pem = fs::read_to_string(public).ok()?;
    match pki::pem_blocks(&pem).map(|b| b.into_iter().next()) {
        Ok(Some((kind, der))) if kind == "PUBLIC KEY" => {
            if der != key.public_key() {
                log(format!(
                    "GetS29Certs Load public cert different: '{}'",
                    public.display()
                ));
                return None;
            }
            Some(key)
        }
        _ => {
            log(format!(
                "GetS29Certs Load public cert failed: '{}'",
                public.display()
            ));
            None
        }
    }
}

/// Writes a file that others cannot read, where the system supports that in a simple way.
fn write_private(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    options.open(path)?.write_all(data)
}

fn create_machine_key(private: &Path, public: &Path) -> pki::Result<()> {
    let subject = [("C", "DE"), ("O", "BMW"), ("CN", "EDIABAS-Tester")];
    let (data, key) = pki::generate_pkcs12(PASSWORD, &subject)?;
    write_private(private, &data).map_err(|e| e.to_string())?;
    fs::write(public, pki::public_key_pem(&key.public_key())).map_err(|e| e.to_string())
}

/// `LoadS29Cert`: a chain of certificates selected by the setting `selectCertificate`
pub(super) fn load_chain(
    path: &str,
    name: &str,
    roots: &[Cert],
    log: Log<'_>,
) -> Option<Vec<Cert>> {
    if !is_dir(path) {
        log(format!("LoadS29Cert path not found: '{path}'"));
        return None;
    }
    let file = Path::new(path).join(format!("{name}.pem"));
    let shown = file.display();
    if !file.is_file() {
        log(format!("LoadS29Cert file not found: '{shown}'"));
        return None;
    }
    let certs = match fs::read_to_string(&file)
        .map_err(|e| e.to_string())
        .and_then(|t| Cert::from_pem(&t))
    {
        Ok(c) => c,
        Err(e) => {
            log(format!("LoadS29Cert exception: '{e}'"));
            return None;
        }
    };
    if certs.len() < 2 {
        log(format!(
            "LoadS29Cert no certificates found in file: '{shown}'"
        ));
        return None;
    }
    if chain_ca(&certs, roots).is_none() {
        log(format!(
            "LoadS29Cert certificate chain validation failed: '{shown}'"
        ));
        return None;
    }
    Some(certs)
}

/// Asks the application for certificates.
pub(super) fn ask_source(
    source: &CertificateSource,
    paths: &Paths,
    vin: &str,
    roots: &[Cert],
    key: &Key,
    log: Log<'_>,
) -> Option<Identity> {
    let trusted: Vec<&[u8]> = roots.iter().map(Cert::der).collect();
    let found = (source.0)(&CertificateRequest {
        vin,
        public_key: &key.public_key(),
        trusted: &trusted,
        trusted_path: Path::new(&paths.trusted),
        certificate_path: Path::new(&paths.certificates),
    });
    let identity = found.filter(|c| c.chain.len() > 1).and_then(|c| {
        let chain = c.chain.iter().map(|d| Cert::from_der(d).ok());
        let key = match c.private_key {
            Some(k) => Key::from_pkcs8(&k).ok()?,
            None => key.clone(),
        };
        Some(Identity {
            chain: chain.collect::<Option<_>>()?,
            key,
        })
    });
    match &identity {
        Some(i) => log(format!("S29 certificates generated: {}", i.chain.len())),
        None => log("S29 certificate generation failed".into()),
    }
    identity
}

// ---- JSON files --------------------------------------------------------------------------------

/// Text in quotation marks with the escapes of `StringEscapeHandling.EscapeHtml`
fn json_text(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' | '&' | '\'' | '<' | '>' => out.push_str(&format!("\\u{:04x}", c as u32)),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 || matches!(c, '\u{85}' | '\u{2028}' | '\u{2029}') => match c {
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                '\t' => out.push_str("\\t"),
                '\u{8}' => out.push_str("\\b"),
                '\u{c}' => out.push_str("\\f"),
                c => out.push_str(&format!("\\u{:04x}", c as u32)),
            },
            c => out.push(c),
        }
    }
    out + "\""
}

fn is_file_name(s: &str) -> bool {
    !s.contains(['/', '\\', ':', '\0'])
}

/// `CreateRequestJson`: writes the request for a certificate for this vehicle
pub(super) fn write_request(path: &str, vin: &str, key: Option<&Key>, log: Log<'_>) -> bool {
    if !is_dir(path) {
        log(format!("CreateRequestJson path not found: '{path}'"));
        return false;
    }
    let vin = crate::dotnet::upper(vin);
    let vin = vin.trim();
    // it becomes part of a file name
    if vin.is_empty() || !is_file_name(vin) {
        log("CreateRequestJson VIN is empty".into());
        return false;
    }
    let Some(key) = key else {
        log("CreateRequestJson machine key pair not available".into());
        return false;
    };
    let message = format!("{vin}{REQUEST_PROFILE}");
    let signature = match key.sign_der(Hash::Sha512, message.as_bytes()) {
        Ok(s) => pki::to_base64(&s),
        Err(e) => {
            log(format!("CreateRequestJson exception: '{e}'"));
            return false;
        }
    };
    let pair = |name: &str, value: &str| format!("\"{name}\": {}", json_text(value));
    let lines = [
        "{".to_string(),
        format!("  {},", pair("vin17", vin)),
        format!("  {},", pair("certReqProfile", REQUEST_PROFILE)),
        format!(
            "  {},",
            pair("publicKey", &pki::to_base64(&key.public_key()))
        ),
        "  \"proofOfPossession\": {".to_string(),
        format!("    {},", pair("signatureType", "SHA512withECDSA")),
        format!("    {}", pair("signature", &signature)),
        "  }".to_string(),
        "}".to_string(),
    ];
    let file = Path::new(path).join(format!(
        "RequestContainer_service-29-{REQUEST_PROFILE}-{vin}.json"
    ));
    match fs::write(file, lines.join(NEW_LINE)) {
        Ok(()) => true,
        Err(e) => {
            log(format!("CreateRequestJson exception: '{e}'"));
            false
        }
    }
}

/// `StoreResponseJsonCerts`: stores the certificates of all answers as `S29-<VIN>.pem`; is there one
/// for this vehicle?
pub(super) fn store_responses(path: &str, certificates: &str, vin: &str, log: Log<'_>) -> bool {
    if !is_dir(path) {
        log(format!("StoreResponseJsonCerts path not found: '{path}'"));
        return false;
    }
    let list = || -> std::io::Result<Vec<(SystemTime, PathBuf)>> {
        let mut files = Vec::new();
        for entry in fs::read_dir(path)? {
            let entry = entry?;
            if entry.path().is_file() {
                files.push((fs::metadata(entry.path())?.modified()?, entry.path()));
            }
        }
        files.sort_by_key(|f| f.0);
        Ok(files)
    };
    let files = match list() {
        Ok(f) => f,
        Err(e) => {
            log(format!("StoreResponseJsonCerts exception: '{e}'"));
            return false;
        }
    };
    let mut found = false;
    for (_, file) in files {
        let json = file
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("json"));
        if !json {
            continue;
        }
        let shown = file.display();
        match store_response(&file, certificates, log) {
            Ok(stored) => found |= crate::dotnet::eq_ignore_case(&stored, vin),
            Err(problem) => {
                // the original removes files that cannot be used
                let deleted = fs::remove_file(&file);
                let (message, exception) = match problem {
                    Problem::Known(m) => (Some(m), None),
                    Problem::Exception(e) => (None, Some(e)),
                };
                if let Some(m) = message {
                    log(m);
                }
                log(match deleted {
                    Ok(()) => format!("StoreResponseJsonCert Old file deleted: '{shown}'"),
                    Err(e) => {
                        format!("StoreResponseJsonCert Delete json file exception: '{e}'")
                    }
                });
                if let Some(e) = exception {
                    log(format!("StoreResponseJsonCert exception: '{e}'"));
                }
            }
        }
    }
    found
}

enum Problem {
    Known(String),
    Exception(String),
}

impl From<String> for Problem {
    fn from(e: String) -> Self {
        Problem::Exception(e)
    }
}

/// `StoreResponseJsonCert`: returns the vehicle identification number
fn store_response(file: &Path, certificates: &str, log: Log<'_>) -> Result<String, Problem> {
    let shown = file.display();
    let known = |m: &str| Problem::Known(format!("StoreResponseJsonCert {m}: '{shown}'"));
    let text = fs::read_to_string(file).map_err(|e| e.to_string())?;
    let json: serde_json::Value =
        serde_json::from_str(text.trim_start_matches('\u{FEFF}')).map_err(|e| e.to_string())?;
    if json.is_null() {
        return Err(known("file invalid"));
    }
    let json = json.as_object().ok_or("Object expected".to_string())?;
    let get = |name: &str| {
        json.iter()
            .find(|(k, v)| k.eq_ignore_ascii_case(name) && !v.is_null())
            .map(|(_, v)| v)
    };
    let (Some(leaf), Some(chain)) = (get("certificate"), get("certificateChain")) else {
        return Err(known("no certificates found in file"));
    };
    let vin = get("vin17").and_then(|v| v.as_str()).unwrap_or_default();
    if vin.is_empty() {
        return Err(known("no VIN found in file"));
    }
    let chain = chain.as_array().ok_or("Array expected".to_string())?;
    let certs = std::iter::once(leaf)
        .chain(chain)
        .map(|c| {
            let text = c.as_str().ok_or("Text expected".to_string())?;
            Cert::from_der(&pki::from_base64(text)?)
        })
        .collect::<pki::Result<Vec<_>>>()?;
    let time = SystemTime::now() + Duration::from_secs(3600);
    let mut pem = String::new();
    for c in &certs {
        if !c.valid_at(time) {
            return Err(Problem::Known(format!(
                "StoreResponseJsonCert certificate not valid: {}",
                c.subject()
            )));
        }
        for line in [
            "-----BEGIN CERTIFICATE-----",
            &pki::to_base64(c.der()),
            "-----END CERTIFICATE-----",
        ] {
            pem.push_str(line);
            pem.push_str(NEW_LINE);
        }
    }
    let vin = crate::dotnet::upper(vin).trim().to_string();
    if !is_file_name(&vin) {
        return Err(known("no VIN found in file"));
    }
    let out = Path::new(certificates).join(format!("S29-{vin}.pem"));
    fs::write(&out, pem).map_err(|e| e.to_string())?;
    log(format!(
        "StoreResponseJsonCert stored certificate: '{}'",
        out.display()
    ));
    Ok(vin)
}

// ---- service 29 --------------------------------------------------------------------------------

/// `AppendS29DataBlock`
fn block(data: &[u8]) -> pki::Result<Vec<u8>> {
    let len = u16::try_from(data.len()).map_err(|_| "Data block too long".to_string())?;
    Ok([&len.to_be_bytes(), data].concat())
}

/// Telegram for the gateway with a length of 16 bits
fn telegram(gateway: u8, data: &[u8]) -> pki::Result<Vec<u8>> {
    let head = [0x80, gateway, 0xF1, 0x00];
    Ok([&head, block(data)?.as_slice()].concat())
}

/// `verifyCertificateUnidirectional` with all certificates of the chain
pub(super) fn certificate_request(gateway: u8, chain: &[Cert]) -> pki::Result<Vec<u8>> {
    let mut certs = Vec::new();
    for c in chain {
        certs.extend(block(c.der())?);
    }
    // there is no ephemeral key
    telegram(
        gateway,
        &[&[0x29, 0x01, 0x00][..], &block(&certs)?, &block(&[])?].concat(),
    )
}

/// The first parameter of an answer, after checking that all of them are complete
pub(super) fn first_parameter(mut data: &[u8]) -> Option<&[u8]> {
    let mut first = None;
    while !data.is_empty() {
        let len = u16::from_be_bytes([*data.first()?, *data.get(1)?]) as usize;
        let value = data.get(2..2 + len)?;
        first.get_or_insert(value);
        data = &data[2 + len..];
    }
    first
}

/// `proofOfOwnership` for the challenge of the vehicle: `CalculateProofOfOwnership`
pub(super) fn proof_request(gateway: u8, key: &Key, challenge: &[u8]) -> pki::Result<Vec<u8>> {
    let random = pki::random::<16>()?;
    let signed = [PROOF_PREFIX, &random, challenge, &[0, 16]].concat();
    let proof = [&random[..], &key.sign_raw(Hash::Sha512, &signed)?].concat();
    telegram(
        gateway,
        &[&[0x29, 0x03][..], &block(&proof)?, &block(&[])?].concat(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parameters() {
        let first = |d: &[u8]| first_parameter(d).map(<[u8]>::to_vec);
        assert_eq!(first(&[0, 2, 7, 8, 0, 0]), Some(vec![7, 8]));
        assert_eq!(first(&[]), None);
        assert_eq!(first(&[0]), None);
        assert_eq!(first(&[0, 2, 7]), None);
        // the original takes the missing bytes from an older telegram
        assert_eq!(first(&[0xFF, 0xF0, 7, 8]), None);
        assert_eq!(first(&[0, 1, 7, 0, 1]), None);
        assert!(block(&[0; 0x10000]).is_err());
    }

    #[test]
    fn proof() {
        let key = pki::generate_pkcs12("", &[]).unwrap().1;
        let challenge = [0x5A; 32];
        let r = proof_request(0x10, &key, &challenge).unwrap();
        assert_eq!(r[..10], [0x80, 0x10, 0xF1, 0, 0, 118, 0x29, 3, 0, 112]);
        assert_eq!(r[122..], [0, 0]);
        let signed = [b"S29UNIPOO", &r[10..26], &challenge, &[0, 16]].concat();
        let mut der = p384::ecdsa::Signature::from_slice(&r[26..122])
            .unwrap()
            .to_der()
            .as_bytes()
            .to_vec();
        let check = |der: &[u8]| {
            pki::verify(
                &key.public_key(),
                pki::Scheme::Ecdsa,
                Hash::Sha512,
                &signed,
                der,
            )
        };
        assert!(check(&der));
        *der.last_mut().unwrap() ^= 1;
        assert!(!check(&der));
    }

    #[test]
    fn json_escapes() {
        assert_eq!(
            json_text("a\"\\<\n\u{1}ü"),
            "\"a\\u0022\\\\\\u003c\\n\\u0001ü\""
        );
    }
}

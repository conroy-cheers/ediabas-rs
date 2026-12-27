//! Certificates and keys for the secured connections: `EdBcTlsUtilities`.

use base64ct::{Base64, Encoding};
use chrono::Datelike;
use p12_keystore as p12;
use p384::ecdsa::signature::hazmat::{PrehashSigner, PrehashVerifier};
use p384::pkcs8::{DecodePrivateKey, EncodePrivateKey};
use rsa::pkcs8::DecodePublicKey;
use rsa::{Pkcs1v15Sign, Pss};
use sha1::Sha1;
use sha2::{Digest as _, Sha256, Sha384, Sha512};
use std::fmt::Write;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use x509_cert::der::asn1::{AnyRef, ObjectIdentifier};
use x509_cert::der::{Decode, Encode, Reader, SliceReader, Tag, Tagged};
use x509_cert::ext::pkix::{BasicConstraints, KeyUsage};
use x509_cert::name::Name;

/// Texts of errors only end up in the trace file.
pub(super) type Result<T, E = String> = std::result::Result<T, E>;

fn text(e: impl std::fmt::Display) -> String {
    e.to_string()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Hash {
    Sha1,
    Sha256,
    Sha384,
    Sha512,
}

impl Hash {
    pub fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            Hash::Sha1 => Sha1::digest(data).to_vec(),
            Hash::Sha256 => Sha256::digest(data).to_vec(),
            Hash::Sha384 => Sha384::digest(data).to_vec(),
            Hash::Sha512 => Sha512::digest(data).to_vec(),
        }
    }
}

/// How a signature was made; the curve of ECDSA follows from the key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Scheme {
    Ecdsa,
    RsaPkcs1,
    RsaPss,
}

/// `id-ecPublicKey` with the curve `secp384r1`, followed by the uncompressed point
const P384_SPKI: [u8; 23] = [
    0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x05, 0x2B,
    0x81, 0x04, 0x00, 0x22, 0x03, 0x62, 0x00,
];

pub(super) const EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
pub(super) const SECP256R1: &str = "1.2.840.10045.3.1.7";
pub(super) const SECP384R1: &str = "1.3.132.0.34";
pub(super) const SECP521R1: &str = "1.3.132.0.35";

// ---- PEM ---------------------------------------------------------------------------------------

/// Type and content of all blocks.  Text between the blocks is ignored.
pub(super) fn pem_blocks(text: &str) -> Result<Vec<(String, Vec<u8>)>> {
    let mut found = Vec::new();
    let mut lines = text.lines().map(str::trim);
    while let Some(line) = lines.next() {
        let Some(kind) = line
            .strip_prefix("-----BEGIN ")
            .and_then(|l| l.strip_suffix("-----"))
        else {
            continue;
        };
        let end = format!("-----END {kind}-----");
        let mut body = String::new();
        loop {
            match lines.next() {
                Some(l) if l == end => break,
                // headers of encrypted keys, which are of no use here
                Some(l) if l.contains(':') => {}
                Some(l) => body.push_str(l),
                None => return Err(format!("{end} not found")),
            }
        }
        found.push((kind.to_string(), from_base64(&body)?));
    }
    Ok(found)
}

pub(super) fn from_base64(text: &str) -> Result<Vec<u8>> {
    let text: String = text.split_ascii_whitespace().collect();
    Base64::decode_vec(&text).map_err(|e| e.to_string())
}

pub(super) fn to_base64(data: &[u8]) -> String {
    Base64::encode_string(data)
}

// ---- certificates ------------------------------------------------------------------------------

/// A certificate together with its original encoding
#[derive(Clone)]
pub(super) struct Cert {
    der: Vec<u8>,
    cert: x509_cert::Certificate,
}

impl Cert {
    pub fn from_der(der: &[u8]) -> Result<Self> {
        Ok(Cert {
            der: der.to_vec(),
            cert: x509_cert::Certificate::from_der(der).map_err(text)?,
        })
    }

    /// All certificates of a PEM file, which must not contain anything else
    pub fn from_pem(text: &str) -> Result<Vec<Self>> {
        pem_blocks(text)?
            .into_iter()
            .map(|(kind, der)| {
                if !kind.ends_with("CERTIFICATE") {
                    return Err("doesn't specify a valid certificate".into());
                }
                Cert::from_der(&der)
            })
            .collect()
    }

    /// The first certificate of a trusted file; the original only reads PEM
    pub fn from_file(data: &[u8]) -> Result<Self> {
        if let Ok(cert) = Cert::from_der(data) {
            return Ok(cert);
        }
        Cert::from_pem(&String::from_utf8_lossy(data))?
            .into_iter()
            .next()
            .ok_or_else(|| "No certificate found".into())
    }

    pub fn der(&self) -> &[u8] {
        &self.der
    }

    pub fn subject(&self) -> String {
        name_text(self.cert.tbs_certificate().subject())
    }

    pub fn fingerprint(&self) -> String {
        let hash = Hash::Sha256.digest(&self.der);
        let hex: Vec<String> = hash.iter().map(|b| format!("{b:02X}")).collect();
        hex.join(":")
    }

    /// Hash of the binding `tls-server-end-point` (RFC 5929)
    pub fn end_point_hash(&self) -> Option<Vec<u8>> {
        let hash = match self.signature_scheme()?.1 {
            Hash::Sha1 => Hash::Sha256,
            h => h,
        };
        Some(hash.digest(&self.der))
    }

    /// `SubjectPublicKeyInfo`
    pub fn public_key(&self) -> Result<Vec<u8>> {
        self.cert
            .tbs_certificate()
            .subject_public_key_info()
            .to_der()
            .map_err(text)
    }

    pub fn valid_at(&self, time: SystemTime) -> bool {
        let v = self.cert.tbs_certificate().validity();
        let time = time.duration_since(UNIX_EPOCH).unwrap_or_default();
        v.not_before.to_unix_duration() <= time && time <= v.not_after.to_unix_duration()
    }

    /// Algorithm of the signature of this certificate
    fn signature_scheme(&self) -> Option<(Scheme, Hash)> {
        Some(
            match self.cert.signature_algorithm().oid.to_string().as_str() {
                "1.2.840.10045.4.1" => (Scheme::Ecdsa, Hash::Sha1),
                "1.2.840.10045.4.3.2" => (Scheme::Ecdsa, Hash::Sha256),
                "1.2.840.10045.4.3.3" => (Scheme::Ecdsa, Hash::Sha384),
                "1.2.840.10045.4.3.4" => (Scheme::Ecdsa, Hash::Sha512),
                "1.2.840.113549.1.1.5" => (Scheme::RsaPkcs1, Hash::Sha1),
                "1.2.840.113549.1.1.11" => (Scheme::RsaPkcs1, Hash::Sha256),
                "1.2.840.113549.1.1.12" => (Scheme::RsaPkcs1, Hash::Sha384),
                "1.2.840.113549.1.1.13" => (Scheme::RsaPkcs1, Hash::Sha512),
                _ => return None,
            },
        )
    }

    fn issued_by(&self, issuer: &Cert) -> bool {
        let tbs = self.cert.tbs_certificate();
        same_name(tbs.issuer(), issuer.cert.tbs_certificate().subject())
    }

    fn signed_by(&self, issuer: &Cert) -> bool {
        let Some((scheme, hash)) = self.signature_scheme() else {
            return false;
        };
        let Some(signed) = signed_part(&self.der) else {
            return false;
        };
        issuer.verify(scheme, hash, signed, self.cert.signature().raw_bytes())
    }

    /// Checks a signature with the key of this certificate.
    pub fn verify(&self, scheme: Scheme, hash: Hash, message: &[u8], signature: &[u8]) -> bool {
        self.public_key()
            .is_ok_and(|k| verify(&k, scheme, hash, message, signature))
    }

    /// May this certificate issue others, with this number of issuers between it and the last one?
    fn may_issue(&self, below: usize) -> bool {
        let tbs = self.cert.tbs_certificate();
        let Ok(Some((_, constraints))) = tbs.get_extension::<BasicConstraints>() else {
            return false;
        };
        let usage = match tbs.get_extension::<KeyUsage>() {
            Ok(u) => u.is_none_or(|(_, u)| u.key_cert_sign()),
            Err(_) => false,
        };
        // limits on names are not evaluated, so they must not be ignored
        let limits_names = tbs
            .extensions()
            .is_some_and(|x| x.iter().any(|e| e.extn_id.to_string() == "2.5.29.30"));
        constraints.ca
            && usage
            && !limits_names
            && constraints
                .path_len_constraint
                .is_none_or(|n| below <= n as usize)
    }

    fn self_issued(&self) -> bool {
        self.issued_by(self)
    }
}

/// The signed part of a certificate as it was received
fn signed_part(der: &[u8]) -> Option<&[u8]> {
    let content = AnyRef::from_der(der).ok()?.value();
    SliceReader::new(content).ok()?.tlv_bytes().ok()
}

/// `GetCertChainCa`: the trusted certificate which issued a chain that starts with the leaf.
///
/// The critical extensions of the manufacturer are accepted like in the original.  Trusted
/// certificates are accepted as they are, all others have to be valid for at least one more hour.
pub(super) fn chain_ca<'a>(chain: &[Cert], roots: &'a [Cert]) -> Option<&'a Cert> {
    let time = SystemTime::now() + Duration::from_secs(3600);
    let mut path = vec![chain.first()?];
    let mut rest: Vec<&Cert> = chain[1..].iter().collect();
    while !rest.is_empty() {
        let last = path[path.len() - 1];
        let next = rest.iter().position(|c| last.issued_by(c))?;
        path.push(rest.remove(next));
    }
    let mut below = 0;
    for (i, cert) in path.iter().enumerate() {
        if !cert.valid_at(time) {
            return None;
        }
        if i > 0 {
            if !cert.may_issue(below) || !path[i - 1].signed_by(cert) {
                return None;
            }
            below += usize::from(!cert.self_issued());
        }
    }
    let last = path[path.len() - 1];
    roots
        .iter()
        .find(|r| last.issued_by(r) && last.signed_by(r))
}

/// Checks a signature with the key of a `SubjectPublicKeyInfo`.
pub(super) fn verify(
    public_key: &[u8],
    scheme: Scheme,
    hash: Hash,
    message: &[u8],
    signature: &[u8],
) -> bool {
    let digest = hash.digest(message);
    if scheme == Scheme::Ecdsa {
        let Ok(info) = x509_cert::spki::SubjectPublicKeyInfoOwned::from_der(public_key) else {
            return false;
        };
        let point = info.subject_public_key.raw_bytes();
        macro_rules! curve {
            ($curve:ident) => {
                $curve::ecdsa::VerifyingKey::from_sec1_bytes(point).is_ok_and(|key| {
                    $curve::ecdsa::Signature::from_der(signature).is_ok_and(
                        |s: $curve::ecdsa::Signature| key.verify_prehash(&digest, &s).is_ok(),
                    )
                })
            };
        }
        return match curve_of(&info).as_deref() {
            Some(SECP256R1) => curve!(p256),
            Some(SECP384R1) => curve!(p384),
            Some(SECP521R1) => curve!(p521),
            _ => false,
        };
    }
    let Ok(key) = rsa::PublicKey::from_public_key_der(public_key) else {
        return false;
    };
    macro_rules! with {
        ($hash:ty) => {
            if scheme == Scheme::RsaPss {
                key.verify(Pss::<$hash>::new(), &digest, signature)
            } else {
                key.verify(Pkcs1v15Sign::new::<$hash>(), &digest, signature)
            }
        };
    }
    match hash {
        Hash::Sha1 => with!(Sha1),
        Hash::Sha256 => with!(Sha256),
        Hash::Sha384 => with!(Sha384),
        Hash::Sha512 => with!(Sha512),
    }
    .is_ok()
}

fn curve_of(info: &x509_cert::spki::SubjectPublicKeyInfoOwned) -> Option<String> {
    if info.algorithm.oid.to_string() != EC_PUBLIC_KEY {
        return None;
    }
    let curve = info.algorithm.parameters.as_ref()?;
    Some(curve.decode_as::<ObjectIdentifier>().ok()?.to_string())
}

/// Curve of an elliptic key
pub(super) fn key_curve(public_key: &[u8]) -> Option<String> {
    curve_of(&x509_cert::spki::SubjectPublicKeyInfoOwned::from_der(public_key).ok()?)
}

// ---- names -------------------------------------------------------------------------------------

/// `X509Name.DefaultSymbols`
const NAME_SYMBOLS: [(&str, &str); 31] = [
    ("2.5.4.6", "C"),
    ("2.5.4.10", "O"),
    ("2.5.4.12", "T"),
    ("2.5.4.11", "OU"),
    ("2.5.4.3", "CN"),
    ("2.5.4.9", "STREET"),
    ("2.5.4.5", "SERIALNUMBER"),
    ("2.5.4.7", "L"),
    ("2.5.4.8", "ST"),
    ("2.5.4.4", "SURNAME"),
    ("2.5.4.42", "GIVENNAME"),
    ("2.5.4.43", "INITIALS"),
    ("2.5.4.44", "GENERATION"),
    ("1.2.840.113549.1.9.1", "E"),
    ("1.2.840.113549.1.9.2", "unstructuredName"),
    ("1.2.840.113549.1.9.8", "unstructuredAddress"),
    ("0.9.2342.19200300.100.1.25", "DC"),
    ("0.9.2342.19200300.100.1.1", "UID"),
    ("2.5.4.45", "UniqueIdentifier"),
    ("2.5.4.46", "DN"),
    ("2.5.4.65", "Pseudonym"),
    ("2.5.4.16", "PostalAddress"),
    ("2.5.4.17", "PostalCode"),
    ("2.5.4.15", "BusinessCategory"),
    ("2.5.4.20", "TelephoneNumber"),
    ("2.5.4.41", "Name"),
    ("2.5.4.13", "Description"),
    ("2.5.4.97", "organizationIdentifier"),
    ("1.3.6.1.5.5.7.9.2", "PlaceOfBirth"),
    ("1.3.6.1.5.5.7.9.4", "CountryOfCitizenship"),
    ("1.3.6.1.5.5.7.9.5", "CountryOfResidence"),
];

/// Relative names with pairs of type and value
fn name_parts(name: &Name) -> Vec<Vec<(String, String)>> {
    name.iter_rdn()
        .map(|rdn| {
            rdn.iter()
                .map(|a| {
                    let bytes = a.value.value();
                    let value = match a.value.tag() {
                        Tag::Utf8String
                        | Tag::PrintableString
                        | Tag::Ia5String
                        | Tag::VisibleString => String::from_utf8_lossy(bytes).into_owned(),
                        Tag::TeletexString => bytes.iter().map(|&b| b as char).collect(),
                        Tag::BmpString => String::from_utf16_lossy(
                            &bytes
                                .as_chunks::<2>()
                                .0
                                .iter()
                                .map(|c| u16::from_be_bytes(*c))
                                .collect::<Vec<_>>(),
                        ),
                        _ => a.value.to_der().unwrap_or_default().iter().fold(
                            String::from("#"),
                            |mut s, b| {
                                let _ = write!(s, "{b:02x}");
                                s
                            },
                        ),
                    };
                    (a.oid.to_string(), value)
                })
                .collect()
        })
        .collect()
}

/// `X509Name.ToString`
fn name_text(name: &Name) -> String {
    let rdns: Vec<String> = name_parts(name)
        .iter()
        .map(|rdn| {
            let parts: Vec<String> = rdn
                .iter()
                .map(|(oid, value)| {
                    let symbol = NAME_SYMBOLS.iter().find(|s| s.0 == oid);
                    let mut s = format!("{}=", symbol.map_or(oid.as_str(), |s| s.1));
                    let leading = value.len() - value.trim_start_matches(' ').len();
                    for (i, c) in value.char_indices() {
                        if matches!(c, ',' | '"' | '\\' | '+' | '=' | '<' | '>' | ';')
                            || i < leading
                        {
                            s.push('\\');
                        }
                        s.push(c);
                    }
                    s
                })
                .collect();
            parts.join("+")
        })
        .collect();
    rdns.join(",")
}

/// Names are compared without regard to case, string type and number of blanks.
fn same_name(a: &Name, b: &Name) -> bool {
    let canonical = |n: &Name| -> Vec<Vec<(String, String)>> {
        let mut parts = name_parts(n);
        for (_, value) in parts.iter_mut().flatten() {
            let words: Vec<&str> = value.split_whitespace().collect();
            *value = words.join(" ").to_lowercase();
        }
        for rdn in &mut parts {
            rdn.sort();
        }
        parts
    };
    a == b || canonical(a) == canonical(b)
}

// ---- keys --------------------------------------------------------------------------------------

/// Private key on the curve `secp384r1`
#[derive(Clone)]
pub(super) struct Key(p384::ecdsa::SigningKey);

impl Key {
    pub fn from_pkcs8(der: &[u8]) -> Result<Self> {
        p384::ecdsa::SigningKey::from_pkcs8_der(der)
            .map(Key)
            .map_err(text)
    }

    fn generate() -> Result<Self> {
        // almost every number is a valid key
        for _ in 0..8 {
            if let Ok(key) = p384::ecdsa::SigningKey::from_slice(&random::<48>()?) {
                return Ok(Key(key));
            }
        }
        Err("No random key found".into())
    }

    /// `SubjectPublicKeyInfo`
    pub fn public_key(&self) -> Vec<u8> {
        let point = self.0.verifying_key().to_sec1_point(false);
        [&P384_SPKI, point.as_bytes()].concat()
    }

    fn sign(&self, hash: Hash, message: &[u8]) -> Result<p384::ecdsa::Signature> {
        self.0.sign_prehash(&hash.digest(message)).map_err(text)
    }

    /// `SignData` with the encoding of X.509
    pub fn sign_der(&self, hash: Hash, message: &[u8]) -> Result<Vec<u8>> {
        Ok(self.sign(hash, message)?.to_der().as_bytes().to_vec())
    }

    /// Both numbers of the signature with 48 bytes each
    pub fn sign_raw(&self, hash: Hash, message: &[u8]) -> Result<Vec<u8>> {
        Ok(self.sign(hash, message)?.to_bytes().to_vec())
    }
}

pub(super) fn random<const N: usize>() -> Result<[u8; N]> {
    let mut data = [0; N];
    getrandom::fill(&mut data).map_err(text)?;
    Ok(data)
}

/// Public key in the form of `PemWriter`
pub(super) fn public_key_pem(public_key: &[u8]) -> String {
    let text = to_base64(public_key);
    let mut pem = String::from("-----BEGIN PUBLIC KEY-----\n");
    for line in text.as_bytes().chunks(64) {
        pem.extend(line.iter().map(|&b| b as char));
        pem.push('\n');
    }
    pem + "-----END PUBLIC KEY-----\n"
}

fn octets(string: &[u8]) -> Option<&[u8]> {
    let any = AnyRef::from_der(string).ok()?;
    (any.tag() == Tag::OctetString).then(|| any.value())
}

/// One element of BER data in DER form.  Elements of unknown length and strings in several parts
/// are the only differences that occur.
fn to_der(data: &mut &[u8], depth: u32) -> Option<Vec<u8>> {
    let (&tag, rest) = data.split_first()?;
    let (&first, mut rest) = rest.split_first()?;
    let mut content;
    let known = match first {
        0x80 => None,
        0..0x80 => Some(first as usize),
        n => {
            let (len, r) = rest.split_at_checked((n & 0x7F) as usize)?;
            rest = r;
            let add = |v: usize, &b: &u8| v.checked_mul(256)?.checked_add(b as usize);
            Some(len.iter().try_fold(0, add)?)
        }
    };
    if let Some(len) = known {
        (content, rest) = rest.split_at_checked(len)?;
    } else {
        content = rest;
    }
    if tag & 0x20 == 0 {
        *data = rest;
        return known.map(|_| element(tag, content));
    }
    let mut parts = Vec::new();
    loop {
        if known.is_some() && content.is_empty() {
            break;
        }
        if known.is_none() && content.starts_with(&[0, 0]) {
            rest = &content[2..];
            break;
        }
        parts.push(to_der(&mut content, depth.checked_sub(1)?)?);
    }
    *data = rest;
    let text = |parts: &[Vec<u8>]| -> Option<Vec<u8>> {
        let mut text = Vec::new();
        for p in parts {
            text.extend(octets(p)?);
        }
        Some(text)
    };
    if tag == 0x24 {
        return Some(element(0x04, &text(&parts)?));
    }
    // the tag of `encryptedContent` replaces that of the string
    if tag == 0x30 && parts.len() == 3 && parts[0][0] == 0x06 && parts[2][0] == 0xA0 {
        let string = AnyRef::from_der(&parts[2]).ok()?.value();
        let mut string = SliceReader::new(string).ok()?;
        let mut pieces = Vec::new();
        while !string.is_finished() {
            pieces.push(string.tlv_bytes().ok()?.to_vec());
        }
        parts[2] = element(0x80, &text(&pieces)?);
    }
    Some(element(tag, &parts.concat()))
}

/// The original writes PKCS #12 files in BER form, but the parser needs DER.  The check sum gets
/// lost with that; damages are still noticed, as the key has to fit to the public key file.
fn pkcs12_to_der(data: &[u8]) -> Option<Vec<u8>> {
    const DEPTH: u32 = 16;
    let outer = to_der(&mut &*data, DEPTH)?;
    if outer == data {
        return Some(outer);
    }
    // version, and the type `data` with an octet string
    let mut file = SliceReader::new(AnyRef::from_der(&outer).ok()?.value()).ok()?;
    let version = file.tlv_bytes().ok()?;
    let safe = AnyRef::from_der(file.tlv_bytes().ok()?).ok()?.value();
    let mut safe = SliceReader::new(safe).ok()?;
    let kind = safe.tlv_bytes().ok()?;
    let content = AnyRef::from_der(safe.tlv_bytes().ok()?).ok()?.value();
    let content = octets(content)?;
    let content = to_der(&mut &*content, DEPTH)?;
    let safe = [kind, &element(0xA0, &element(0x04, &content))].concat();
    Some(element(0x30, &[version, &element(0x30, &safe)].concat()))
}

/// `LoadPkcs12Key`: the first private key that has a certificate
pub(super) fn load_pkcs12(data: &[u8], password: &str) -> Option<(Key, Vec<Cert>)> {
    let data = pkcs12_to_der(data)?;
    let store =
        p12::KeyStore::from_pkcs12(&data, password, p12::Pkcs12ImportPolicy::Relaxed).ok()?;
    store.entries().find_map(|(_, entry)| {
        let p12::KeyStoreEntry::PrivateKeyChain(chain) = entry else {
            return None;
        };
        let certs: Vec<Cert> = chain
            .certs()
            .iter()
            .map(|c| Cert::from_der(c.as_der()).ok())
            .collect::<Option<_>>()?;
        if certs.is_empty() {
            return None;
        }
        Some((Key::from_pkcs8(chain.key().as_der()).ok()?, certs))
    })
}

/// `GenerateEcKeyPair`: a new key with a certificate it signs itself, as PKCS #12 file, and the
/// public key
pub(super) fn generate_pkcs12(password: &str, subject: &[(&str, &str)]) -> Result<(Vec<u8>, Key)> {
    let key = Key::generate()?;
    let cert = self_signed(&key, subject)?;
    let mut store = p12::KeyStore::new();
    let chain = p12::PrivateKeyChain::new(
        Hash::Sha1.digest(&key.public_key()),
        p12::PrivateKey::from_der(key.0.to_pkcs8_der().map_err(text)?.as_bytes()).map_err(text)?,
        [p12::Certificate::from_der(&cert).map_err(text)?],
    );
    store.add_entry("alias", p12::KeyStoreEntry::PrivateKeyChain(chain));
    let data = store.writer(password).write().map_err(text)?;
    Ok((data, key))
}

/// Element with this tag
fn element(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match content.len() {
        n @ 0..0x80 => out.push(n as u8),
        n => {
            let len: Vec<u8> = n
                .to_be_bytes()
                .into_iter()
                .skip_while(|&b| b == 0)
                .collect();
            out.push(0x80 | len.len() as u8);
            out.extend(len);
        }
    }
    out.extend(content);
    out
}

/// Certificate with the serial number 1, valid for ten years, signed with `ecdsa-with-SHA256`
fn self_signed(key: &Key, subject: &[(&str, &str)]) -> Result<Vec<u8>> {
    const SEQUENCE: u8 = 0x30;
    let oid = |s: &str| -> Result<Vec<u8>> {
        ObjectIdentifier::new(s)
            .map_err(text)?
            .to_der()
            .map_err(text)
    };
    let algorithm = element(SEQUENCE, &oid("1.2.840.10045.4.3.2")?);
    let mut name = Vec::new();
    for (kind, value) in subject {
        let id = NAME_SYMBOLS
            .iter()
            .find(|s| s.1 == *kind)
            .ok_or("Unknown name")?;
        // countries are printable strings, all others UTF-8
        let tag = if *kind == "C" { 0x13 } else { 0x0C };
        let pair = [oid(id.0)?, element(tag, value.as_bytes())].concat();
        name.extend(element(0x31, &element(SEQUENCE, &pair)));
    }
    let name = element(SEQUENCE, &name);
    let now = chrono::Utc::now();
    let time = |t: chrono::DateTime<chrono::Utc>| {
        // from 2050 on, years have four digits
        if t.year() < 2050 {
            element(0x17, t.format("%y%m%d%H%M%SZ").to_string().as_bytes())
        } else {
            element(0x18, t.format("%Y%m%d%H%M%SZ").to_string().as_bytes())
        }
    };
    let end = now
        .checked_add_months(chrono::Months::new(120))
        .ok_or("Date out of range")?;
    let validity = [time(now - chrono::Duration::minutes(5)), time(end)].concat();
    let body = element(
        SEQUENCE,
        &[
            element(0xA0, &[0x02, 0x01, 0x02]), // version 3
            vec![0x02, 0x01, 0x01],
            algorithm.clone(),
            name.clone(),
            element(SEQUENCE, &validity),
            name,
            key.public_key(),
        ]
        .concat(),
    );
    let signature = [vec![0], key.sign_der(Hash::Sha256, &body)?].concat();
    Ok(element(
        SEQUENCE,
        &[body, algorithm, element(0x03, &signature)].concat(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    const DE: [(&str, &str); 2] = [("C", "DE"), ("CN", "Test, a+b")];

    #[test]
    fn key_file() {
        let (data, key) = generate_pkcs12("secret", &DE).unwrap();
        assert!(load_pkcs12(&data, "other").is_none());
        let (loaded, certs) = load_pkcs12(&data, "secret").unwrap();
        assert_eq!(loaded.public_key(), key.public_key());
        let cert = &certs[0];
        assert_eq!(cert.public_key().unwrap(), key.public_key());
        assert_eq!(cert.subject(), "C=DE,CN=Test\\, a\\+b");
        assert!(cert.valid_at(SystemTime::now()) && cert.issued_by(cert) && cert.signed_by(cert));
        // it is its own issuer, but not allowed to issue others
        assert!(chain_ca(&certs, &certs).is_some());
        assert!(!cert.may_issue(0));
        let (_, other) = generate_pkcs12("", &DE).unwrap();
        assert!(!verify(
            &other.public_key(),
            Scheme::Ecdsa,
            Hash::Sha256,
            signed_part(cert.der()).unwrap(),
            cert.cert.signature().raw_bytes()
        ));
    }

    /// Writes the elements of the outer levels without a length, like Bouncy Castle does.
    fn to_ber(der: &[u8], levels: u32) -> Vec<u8> {
        if levels == 0 || der[0] & 0x20 == 0 {
            return der.to_vec();
        }
        let mut inner = SliceReader::new(AnyRef::from_der(der).unwrap().value()).unwrap();
        let mut out = vec![der[0], 0x80];
        while !inner.is_finished() {
            let part = inner.tlv_bytes().unwrap();
            if part[0] == 0x04 && part.len() > 1100 {
                out.extend([0x24, 0x80]);
                for c in AnyRef::from_der(part).unwrap().value().chunks(1000) {
                    out.extend(element(0x04, c));
                }
                out.extend([0, 0]);
            } else {
                out.extend(to_ber(part, levels - 1));
            }
        }
        out.extend([0, 0]);
        out
    }

    #[test]
    fn key_file_without_lengths() {
        let (data, key) = generate_pkcs12("secret", &DE).unwrap();
        let ber = to_ber(&data, 9);
        assert_ne!(ber, data);
        assert_eq!(to_der(&mut &*ber, 16).unwrap(), data);
        let (loaded, _) = load_pkcs12(&ber, "secret").unwrap();
        assert_eq!(loaded.public_key(), key.public_key());
        for n in 0..ber.len() {
            assert!(to_der(&mut &ber[..n], 16).is_none());
        }
        assert!(to_der(&mut &[0x30, 0x80].repeat(1000)[..], 16).is_none());
    }

    #[test]
    fn pem() {
        let key = Key::generate().unwrap().public_key();
        let text = public_key_pem(&key);
        let blocks = pem_blocks(&format!("text\r\n{}", text.replace('\n', "\r\n"))).unwrap();
        assert_eq!(blocks, [("PUBLIC KEY".into(), key)]);
        assert!(pem_blocks(&text[..100]).is_err());
        assert!(Cert::from_pem(&text).is_err());
        assert!(Cert::from_pem("").unwrap().is_empty());
    }
}

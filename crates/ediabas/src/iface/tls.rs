//! TLS for DoIP: `CreateBcSslStream`, `CreateSslStream` and `EdBcTlsClient`.
//!
//! The vehicle has to present a certificate issued by one of the trusted certificates.  Its name is
//! not checked, and no client certificate is presented; the client authenticates with service 29.

use super::pki::{self, chain_ca, Cert, Hash, Scheme};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{
    AlertDescription, CertificateError, ClientConfig, ClientConnection, DigitallySignedStruct,
    Error, ProtocolVersion, SignatureScheme,
};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Shutdown, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

/// `SslAuthTimeout`
const HANDSHAKE_TIMEOUT: Duration = Duration::from_millis(5000);

/// Checks the certificate of the vehicle and collects messages about it.
struct Verifier {
    roots: Vec<Cert>,
    schemes: Vec<SignatureScheme>,
    chain: Mutex<Vec<Cert>>,
}

impl std::fmt::Debug for Verifier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Verifier").finish_non_exhaustive()
    }
}

impl Verifier {
    fn signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
        fixed_curve: bool,
    ) -> Result<HandshakeSignatureValid, Error> {
        use SignatureScheme as S;
        let bad = |e| Err(Error::InvalidCertificate(e));
        let (scheme, hash, curve) = match signed.scheme {
            S::ECDSA_NISTP256_SHA256 => (Scheme::Ecdsa, Hash::Sha256, Some(pki::SECP256R1)),
            S::ECDSA_NISTP384_SHA384 => (Scheme::Ecdsa, Hash::Sha384, Some(pki::SECP384R1)),
            S::ECDSA_NISTP521_SHA512 => (Scheme::Ecdsa, Hash::Sha512, Some(pki::SECP521R1)),
            S::RSA_PSS_SHA256 => (Scheme::RsaPss, Hash::Sha256, None),
            S::RSA_PSS_SHA384 => (Scheme::RsaPss, Hash::Sha384, None),
            S::RSA_PSS_SHA512 => (Scheme::RsaPss, Hash::Sha512, None),
            S::RSA_PKCS1_SHA256 => (Scheme::RsaPkcs1, Hash::Sha256, None),
            S::RSA_PKCS1_SHA384 => (Scheme::RsaPkcs1, Hash::Sha384, None),
            S::RSA_PKCS1_SHA512 => (Scheme::RsaPkcs1, Hash::Sha512, None),
            _ => return bad(CertificateError::BadSignature),
        };
        let Ok(cert) = Cert::from_der(cert) else {
            return bad(CertificateError::BadEncoding);
        };
        let Ok(key) = cert.public_key() else {
            return bad(CertificateError::BadEncoding);
        };
        // TLS 1.3 binds the curve to the scheme and does not allow PKCS #1 signatures
        let fits = !fixed_curve
            || scheme != Scheme::RsaPkcs1
                && (curve.is_none() || pki::key_curve(&key).as_deref() == curve);
        if !fits || !pki::verify(&key, scheme, hash, message, signed.signature()) {
            return bad(CertificateError::BadSignature);
        }
        Ok(HandshakeSignatureValid::assertion())
    }
}

impl ServerCertVerifier for Verifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let chain = std::iter::once(end_entity)
            .chain(intermediates)
            .map(|c| Cert::from_der(c))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| Error::InvalidCertificate(CertificateError::BadEncoding))?;
        let trusted = chain_ca(&chain, &self.roots).is_some();
        *self.chain.lock().unwrap_or_else(|e| e.into_inner()) = chain;
        if !trusted {
            return Err(Error::InvalidCertificate(CertificateError::UnknownIssuer));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.signature(message, cert, signed, false)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signed: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.signature(message, cert, signed, true)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes.clone()
    }
}

/// Why there is no secured connection
#[derive(Debug)]
pub(super) enum TlsError {
    /// One side refused the other.
    Refused(Error),
    /// The other side closed the connection during the handshake.
    Closed,
    /// The connection was lost, cancelled or timed out.
    Io(io::Error),
}

impl TlsError {
    /// Code of the alert, like the TLS implementation of the original chooses it
    fn alert(&self) -> u8 {
        let alert = match self {
            TlsError::Refused(e) => match e {
                Error::InvalidCertificate(c) => c.clone().into(),
                Error::AlertReceived(a) => *a,
                Error::PeerIncompatible(_) => AlertDescription::HandshakeFailure,
                Error::PeerMisbehaved(_) => AlertDescription::IllegalParameter,
                Error::DecryptError => AlertDescription::BadRecordMac,
                Error::InvalidMessage(_)
                | Error::InappropriateMessage { .. }
                | Error::InappropriateHandshakeMessage { .. } => {
                    AlertDescription::UnexpectedMessage
                }
                _ => AlertDescription::InternalError,
            },
            TlsError::Closed => AlertDescription::HandshakeFailure,
            TlsError::Io(_) => AlertDescription::InternalError,
        };
        alert.into()
    }
}

/// `AlertDescription.GetText`
fn alert_text(code: u8) -> String {
    let name = ALERTS.iter().find(|a| a.0 == code);
    format!("{}({code})", name.map_or("UNKNOWN", |a| a.1))
}

impl std::fmt::Display for TlsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TlsError::Io(e) => {
                let e = match e.kind() {
                    io::ErrorKind::TimedOut => "Connection timed out".into(),
                    _ => e.to_string(),
                };
                let text = "Unable to read data from the transport connection";
                write!(f, "{text}: {e}.\r\n{e}")
            }
            TlsError::Refused(e)
                if !matches!(e, Error::InvalidCertificate(_) | Error::AlertReceived(_)) =>
            {
                write!(f, "{}; {e}", alert_text(self.alert()))
            }
            _ => f.write_str(&alert_text(self.alert())),
        }
    }
}

impl From<io::Error> for TlsError {
    fn from(e: io::Error) -> Self {
        // errors of the protocol come back wrapped
        match e.downcast::<Error>() {
            Ok(e) => TlsError::Refused(e),
            // the other side closed it before it was sent anything
            Err(e) if e.kind() == io::ErrorKind::BrokenPipe => TlsError::Closed,
            Err(e) => TlsError::Io(e),
        }
    }
}

/// Secured connection, shared by the sender and the receiver thread
struct Session {
    socket: TcpStream,
    tls: Mutex<ClientConnection>,
    /// nothing can be sent or received any more
    closed: AtomicBool,
    traced: bool,
}

impl Session {
    fn check(&self) -> io::Result<()> {
        if self.closed.load(Ordering::Relaxed) {
            return Err(io::Error::other(
                "Cannot write application data on closed/failed TLS connection",
            ));
        }
        Ok(())
    }

    fn lock(&self) -> MutexGuard<'_, ClientConnection> {
        self.tls.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn flush(&self, tls: &mut ClientConnection) -> io::Result<()> {
        while tls.wants_write() {
            tls.write_tls(&mut &self.socket)?;
        }
        Ok(())
    }
}

/// One end of a secured connection.  A clone can be used by another thread; only one of them may read.
pub(super) struct TlsStream {
    session: Arc<Session>,
    /// received, but not yet decrypted
    raw: Vec<u8>,
}

impl TlsStream {
    /// Runs the handshake.  With `traced`, messages for the trace file go to `log`.
    pub fn connect(
        socket: TcpStream,
        ip: IpAddr,
        roots: &[Cert],
        cancel: &AtomicBool,
        traced: bool,
        mut log: impl FnMut(String),
    ) -> Result<Self, TlsError> {
        let mut log = |t| {
            if traced {
                log(t);
            }
        };
        let provider = Arc::new(rustls_rustcrypto::provider());
        let verifier = Arc::new(Verifier {
            roots: roots.to_vec(),
            schemes: [
                SignatureScheme::ECDSA_NISTP384_SHA384,
                SignatureScheme::ECDSA_NISTP256_SHA256,
                SignatureScheme::ECDSA_NISTP521_SHA512,
                SignatureScheme::RSA_PSS_SHA512,
                SignatureScheme::RSA_PSS_SHA384,
                SignatureScheme::RSA_PSS_SHA256,
                SignatureScheme::RSA_PKCS1_SHA512,
                SignatureScheme::RSA_PKCS1_SHA384,
                SignatureScheme::RSA_PKCS1_SHA256,
            ]
            .into(),
            chain: Mutex::default(),
        });
        let mut config = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(TlsError::Refused)?
            .dangerous()
            .with_custom_certificate_verifier(verifier.clone())
            .with_no_client_auth();
        // every connection stands for itself
        config.resumption = rustls::client::Resumption::disabled();
        // with an address, no name is sent
        let mut tls = ClientConnection::new(Arc::new(config), ServerName::IpAddress(ip.into()))
            .map_err(TlsError::Refused)?;
        let end = Instant::now() + HANDSHAKE_TIMEOUT;
        let result = handshake(&socket, &mut tls, cancel, end);
        let chain = verifier.chain.lock().unwrap_or_else(|e| e.into_inner());
        log_handshake(&tls, &chain, &mut log);
        drop(chain);
        if let Err(e) = result {
            let alert = alert_text(e.alert());
            if matches!(e, TlsError::Refused(Error::AlertReceived(_))) {
                log(format!("TLS client received alert: 'fatal(2)' '{alert}'"));
            } else {
                log(format!("TLS client alert: 'fatal(2)' '{alert}'"));
                for kind in ["message", "cause"] {
                    log(format!("Alert {kind}: 'Failed to read record'"));
                }
            }
            return Err(e);
        }
        socket.set_read_timeout(None)?;
        Ok(TlsStream {
            session: Arc::new(Session {
                socket,
                tls: Mutex::new(tls),
                closed: AtomicBool::new(false),
                traced,
            }),
            raw: Vec::new(),
        })
    }

    pub fn try_clone(&self) -> Self {
        TlsStream {
            session: self.session.clone(),
            raw: Vec::new(),
        }
    }

    /// Tells the other side that nothing will follow, and closes the connection.  The result tells
    /// if this has to be written to the trace file.
    pub fn shutdown(&self) -> bool {
        let open = self.session.check().is_ok();
        if open {
            self.session.closed.store(true, Ordering::Relaxed);
            let mut tls = self.session.lock();
            tls.send_close_notify();
            // do not wait if the other side does not read any more
            let timeout = Some(Duration::from_millis(100));
            let _ = self.session.socket.set_write_timeout(timeout);
            let _ = self.session.flush(&mut tls);
        }
        let _ = self.session.socket.shutdown(Shutdown::Both);
        open && self.session.traced
    }
}

/// Lines of the trace file when a connection is closed
pub(super) const CLOSED: [&str; 2] = [
    "TLS client alert: 'warning(1)' 'close_notify(0)'",
    "Alert message: 'Connection closed'",
];

impl Read for TlsStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let r = self.receive(buf);
        if !matches!(r, Ok(n) if n > 0) {
            // unlike a plain one, a secured connection that ended in one direction is of no use
            self.session.closed.store(true, Ordering::Relaxed);
        }
        r
    }
}

impl TlsStream {
    fn receive(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            {
                let mut tls = self.session.lock();
                match tls.reader().read(buf) {
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    r => return r,
                }
                if !self.raw.is_empty() {
                    let n = tls.read_tls(&mut self.raw.as_slice())?;
                    self.raw.drain(..n);
                    let state = tls.process_new_packets();
                    // answers of the protocol, or an alert
                    self.session.flush(&mut tls)?;
                    state.map_err(io::Error::other)?;
                    continue;
                }
            }
            // the sender must not have to wait for this
            let mut data = [0; 4096];
            let n = (&self.session.socket).read(&mut data)?;
            if n == 0 {
                return Ok(0);
            }
            self.raw.extend(&data[..n]);
        }
    }
}

impl Write for TlsStream {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        self.session.check()?;
        let mut tls = self.session.lock();
        let n = tls.writer().write(data)?;
        self.session.flush(&mut tls)?;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.session.flush(&mut self.session.lock())
    }
}

fn handshake(
    mut socket: &TcpStream,
    tls: &mut ClientConnection,
    cancel: &AtomicBool,
    end: Instant,
) -> Result<(), TlsError> {
    loop {
        while tls.wants_write() {
            tls.write_tls(&mut socket)?;
        }
        if !tls.is_handshaking() {
            return Ok(());
        }
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(TlsError::Io(io::ErrorKind::TimedOut.into()));
        }
        if cancel.load(Ordering::Relaxed) {
            return Err(TlsError::Io(io::ErrorKind::Interrupted.into()));
        }
        // wake up regularly to notice a cancellation
        socket.set_read_timeout(Some(left.min(Duration::from_millis(50))))?;
        match tls.read_tls(&mut socket) {
            Ok(0) => return Err(TlsError::Closed),
            Ok(_) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) =>
            {
                continue
            }
            Err(e) => return Err(e.into()),
        }
        if let Err(e) = tls.process_new_packets() {
            // the alert for the other side
            let _ = tls.write_tls(&mut socket);
            return Err(TlsError::Refused(e));
        }
    }
}

/// The messages which the callbacks of `EdBcTlsClient` write
fn log_handshake(tls: &ClientConnection, chain: &[Cert], log: &mut impl FnMut(String)) {
    let version = tls.protocol_version();
    if let Some(v) = version {
        let name = match v {
            ProtocolVersion::TLSv1_3 => "TLS 1.3".into(),
            ProtocolVersion::TLSv1_2 => "TLS 1.2".into(),
            v => format!("{v:?}"),
        };
        log(format!("TLS client negotiated: {name}"));
    }
    if let Some(suite) = tls.negotiated_cipher_suite() {
        let id = u16::from(suite.suite());
        log(format!("TLS client selected cipher suite: {id}"));
    }
    if chain.is_empty() {
        return;
    }
    log(format!("TLS client server chain length: {}", chain.len()));
    for cert in chain {
        log(format!(
            "fingerprint:SHA-256: '{}' ({})",
            cert.fingerprint(),
            cert.subject()
        ));
    }
    if version == Some(ProtocolVersion::TLSv1_2) && !tls.is_handshaking() {
        let hash = chain[0].end_point_hash().unwrap_or_default();
        let hex: String = hash.iter().map(|b| format!("{b:02x}")).collect();
        log(format!("tls-server-end-point: '{hex}'"));
    }
}

const ALERTS: [(u8, &str); 16] = [
    (10, "unexpected_message"),
    (20, "bad_record_mac"),
    (40, "handshake_failure"),
    (42, "bad_certificate"),
    (43, "unsupported_certificate"),
    (44, "certificate_revoked"),
    (45, "certificate_expired"),
    (46, "certificate_unknown"),
    (47, "illegal_parameter"),
    (48, "unknown_ca"),
    (49, "access_denied"),
    (50, "decode_error"),
    (51, "decrypt_error"),
    (70, "protocol_version"),
    (80, "internal_error"),
    (116, "certificate_required"),
];

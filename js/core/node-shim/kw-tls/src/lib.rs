use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::UnbufferedClientConnection;
use rustls::crypto::{CryptoProvider, GetRandomFailed, SecureRandom};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::time_provider::TimeProvider;
use rustls::unbuffered::{ConnectionState, EncodeError, EncryptError, UnbufferedStatus};
use rustls::{ClientConfig, DigitallySignedStruct, Error, RootCertStore, SignatureScheme};

#[link(wasm_import_module = "env")]
extern "C" {
    fn random_fill(ptr: *mut u8, len: usize);
    fn now_secs() -> f64;
}

fn custom_getrandom(buf: &mut [u8]) -> Result<(), getrandom::Error> {
    unsafe { random_fill(buf.as_mut_ptr(), buf.len()) };
    Ok(())
}
getrandom::register_custom_getrandom!(custom_getrandom);

#[derive(Debug)]
struct HostRandom;

impl SecureRandom for HostRandom {
    fn fill(&self, buf: &mut [u8]) -> Result<(), GetRandomFailed> {
        unsafe { random_fill(buf.as_mut_ptr(), buf.len()) };
        Ok(())
    }
}

#[derive(Debug)]
struct HostTime;

impl TimeProvider for HostTime {
    fn current_time(&self) -> Option<UnixTime> {
        let secs = unsafe { now_secs() };
        if secs.is_finite() && secs >= 0.0 {
            Some(UnixTime::since_unix_epoch(Duration::from_secs_f64(secs)))
        } else {
            Some(UnixTime::since_unix_epoch(Duration::from_secs(1_735_689_600)))
        }
    }
}

#[derive(Debug)]
struct InsecureVerifier;

impl ServerCertVerifier for InsecureVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        crypto_provider().signature_verification_algorithms.supported_schemes()
    }
}

fn crypto_provider() -> Arc<CryptoProvider> {
    static PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    PROVIDER
        .get_or_init(|| {
            let mut p = rustls_rustcrypto::provider();
            p.secure_random = &HostRandom;
            Arc::new(p)
        })
        .clone()
}

fn root_store() -> Arc<RootCertStore> {
    static ROOTS: OnceLock<Arc<RootCertStore>> = OnceLock::new();
    ROOTS
        .get_or_init(|| {
            let mut store = RootCertStore::empty();
            store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            Arc::new(store)
        })
        .clone()
}

struct Session {
    conn: UnbufferedClientConnection,
    in_net: Vec<u8>,
    out_net: Vec<u8>,
    in_plain: Vec<u8>,
    out_plain: Vec<u8>,
    handshake_done: bool,
    peer_closed: bool,
    want_close: bool,
    close_sent: bool,
}

impl Session {
    fn step(&mut self) -> Result<(), String> {
        let mut scratch = vec![0u8; 24576];
        for _ in 0..256 {
            let mut progressed = false;
            let UnbufferedStatus { discard, state } =
                self.conn.process_tls_records(&mut self.in_net);
            let res: Result<bool, String> = match state {
                Ok(ConnectionState::EncodeTlsData(mut enc)) => {
                    loop {
                        match enc.encode(&mut scratch) {
                            Ok(n) => {
                                self.out_net.extend_from_slice(&scratch[..n]);
                                break Ok(true);
                            }
                            Err(EncodeError::InsufficientSize(e)) => {
                                scratch.resize(e.required_size, 0);
                            }
                            Err(e) => break Err(format!("tls encode: {e}")),
                        }
                    }
                }
                Ok(ConnectionState::TransmitTlsData(tx)) => {
                    tx.done();
                    Ok(true)
                }
                Ok(ConnectionState::ReadTraffic(mut rd)) => {
                    while let Some(rec) = rd.next_record() {
                        match rec {
                            Ok(r) => self.in_plain.extend_from_slice(r.payload),
                            Err(e) => return Err(format!("tls read record: {e}")),
                        }
                    }
                    Ok(true)
                }
                Ok(ConnectionState::ReadEarlyData(_)) => Ok(true),
                Ok(ConnectionState::PeerClosed) => {
                    self.peer_closed = true;
                    Ok(true)
                }
                Ok(ConnectionState::Closed) => {
                    self.peer_closed = true;
                    Ok(false)
                }
                Ok(ConnectionState::BlockedHandshake) => Ok(false),
                Ok(ConnectionState::WriteTraffic(mut wt)) => {
                    self.handshake_done = true;
                    let mut wrote_any = false;
                    while !self.out_plain.is_empty() {
                        let chunk_len = self.out_plain.len().min(16384);
                        loop {
                            match wt.encrypt(&self.out_plain[..chunk_len], &mut scratch) {
                                Ok(n) => {
                                    self.out_net.extend_from_slice(&scratch[..n]);
                                    self.out_plain.drain(..chunk_len);
                                    wrote_any = true;
                                    break;
                                }
                                Err(EncryptError::InsufficientSize(e)) => {
                                    scratch.resize(e.required_size, 0);
                                }
                                Err(e) => return Err(format!("tls encrypt: {e}")),
                            }
                        }
                    }
                    if self.want_close && !self.close_sent {
                        loop {
                            match wt.queue_close_notify(&mut scratch) {
                                Ok(n) => {
                                    self.out_net.extend_from_slice(&scratch[..n]);
                                    self.close_sent = true;
                                    wrote_any = true;
                                    break;
                                }
                                Err(EncryptError::InsufficientSize(e)) => {
                                    scratch.resize(e.required_size, 0);
                                }
                                Err(e) => return Err(format!("tls close_notify: {e}")),
                            }
                        }
                    }
                    Ok(wrote_any)
                }
                Ok(_) => Ok(false),
                Err(e) => Err(format!("tls error: {e}")),
            };
            if discard > 0 {
                self.in_net.drain(..discard);
                progressed = true;
            }
            match res {
                Ok(true) => progressed = true,
                Ok(false) => {}
                Err(e) => return Err(e),
            }
            if !progressed {
                break;
            }
        }
        Ok(())
    }
}

struct State {
    next_id: u32,
    sessions: HashMap<u32, Session>,
    last_error: String,
}

thread_local! {
    static STATE: RefCell<State> = RefCell::new(State {
        next_id: 1,
        sessions: HashMap::new(),
        last_error: String::new(),
    });
}

fn set_err(msg: impl Into<String>) {
    let m = msg.into();
    STATE.with(|s| s.borrow_mut().last_error = m);
}

#[no_mangle]
pub extern "C" fn alloc(len: usize) -> *mut u8 {
    let mut buf = Vec::<u8>::with_capacity(len);
    let ptr = buf.as_mut_ptr();
    std::mem::forget(buf);
    ptr
}

#[no_mangle]
pub extern "C" fn dealloc(ptr: *mut u8, len: usize) {
    if !ptr.is_null() {
        unsafe {
            let _ = Vec::from_raw_parts(ptr, 0, len);
        }
    }
}

#[no_mangle]
pub extern "C" fn tls_last_error(out_ptr: *mut u8, cap: usize) -> usize {
    STATE.with(|s| {
        let st = s.borrow();
        let bytes = st.last_error.as_bytes();
        let n = bytes.len().min(cap);
        if n > 0 && !out_ptr.is_null() {
            unsafe { std::ptr::copy_nonoverlapping(bytes.as_ptr(), out_ptr, n) };
        }
        n
    })
}

#[no_mangle]
pub extern "C" fn tls_new(
    host_ptr: *const u8,
    host_len: usize,
    alpn_ptr: *const u8,
    alpn_len: usize,
    insecure: u32,
) -> u32 {
    let host_bytes = if host_len == 0 || host_ptr.is_null() {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(host_ptr, host_len) }
    };
    let host_str = match std::str::from_utf8(host_bytes) {
        Ok(s) => s,
        Err(e) => {
            set_err(format!("invalid host UTF-8: {e}"));
            return 0;
        }
    };
    let server_name = match ServerName::try_from(host_str.to_string()) {
        Ok(sn) => sn,
        Err(e) => {
            set_err(format!("invalid server name '{host_str}': {e}"));
            return 0;
        }
    };

    let builder = match ClientConfig::builder_with_details(crypto_provider(), Arc::new(HostTime))
        .with_safe_default_protocol_versions()
    {
        Ok(b) => b,
        Err(e) => {
            set_err(format!("tls config builder: {e}"));
            return 0;
        }
    };

    let mut cfg = if insecure != 0 {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(InsecureVerifier))
            .with_no_client_auth()
    } else {
        builder.with_root_certificates(root_store()).with_no_client_auth()
    };

    if alpn_len > 0 && !alpn_ptr.is_null() {
        let alpn_bytes = unsafe { std::slice::from_raw_parts(alpn_ptr, alpn_len) };
        if let Ok(alpn_str) = std::str::from_utf8(alpn_bytes) {
            for proto in alpn_str.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                cfg.alpn_protocols.push(proto.as_bytes().to_vec());
            }
        }
    }

    let conn = match UnbufferedClientConnection::new(Arc::new(cfg), server_name) {
        Ok(c) => c,
        Err(e) => {
            set_err(format!("UnbufferedClientConnection::new: {e}"));
            return 0;
        }
    };

    let mut sess = Session {
        conn,
        in_net: Vec::new(),
        out_net: Vec::new(),
        in_plain: Vec::new(),
        out_plain: Vec::new(),
        handshake_done: false,
        peer_closed: false,
        want_close: false,
        close_sent: false,
    };
    if let Err(e) = sess.step() {
        set_err(e);
        return 0;
    }

    STATE.with(|s| {
        let mut st = s.borrow_mut();
        let id = st.next_id;
        st.next_id = st.next_id.wrapping_add(1).max(1);
        st.sessions.insert(id, sess);
        id
    })
}

#[no_mangle]
pub extern "C" fn tls_feed_net(handle: u32, ptr: *const u8, len: usize) -> i32 {
    let data = if len == 0 || ptr.is_null() {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(ptr, len) }
    };
    STATE.with(|s| {
        let mut st = s.borrow_mut();
        let Some(sess) = st.sessions.get_mut(&handle) else {
            st.last_error = "invalid tls handle".into();
            return -2;
        };
        if !data.is_empty() {
            sess.in_net.extend_from_slice(data);
        }
        match sess.step() {
            Ok(()) => 0,
            Err(e) => {
                st.last_error = e;
                -4
            }
        }
    })
}

#[no_mangle]
pub extern "C" fn tls_pull_net(handle: u32, out_ptr: *mut u8, cap: usize) -> i32 {
    if cap == 0 || out_ptr.is_null() {
        return 0;
    }
    let out = unsafe { std::slice::from_raw_parts_mut(out_ptr, cap) };
    STATE.with(|s| {
        let mut st = s.borrow_mut();
        let Some(sess) = st.sessions.get_mut(&handle) else {
            return -2;
        };
        let n = sess.out_net.len().min(cap);
        if n > 0 {
            out[..n].copy_from_slice(&sess.out_net[..n]);
            sess.out_net.drain(..n);
        }
        n as i32
    })
}

#[no_mangle]
pub extern "C" fn tls_write_plain(handle: u32, ptr: *const u8, len: usize) -> i32 {
    if len == 0 || ptr.is_null() {
        return 0;
    }
    let data = unsafe { std::slice::from_raw_parts(ptr, len) };
    STATE.with(|s| {
        let mut st = s.borrow_mut();
        let Some(sess) = st.sessions.get_mut(&handle) else {
            return -2;
        };
        sess.out_plain.extend_from_slice(data);
        match sess.step() {
            Ok(()) => data.len() as i32,
            Err(e) => {
                st.last_error = e;
                -3
            }
        }
    })
}

#[no_mangle]
pub extern "C" fn tls_read_plain(handle: u32, out_ptr: *mut u8, cap: usize) -> i32 {
    if cap == 0 || out_ptr.is_null() {
        return 0;
    }
    let out = unsafe { std::slice::from_raw_parts_mut(out_ptr, cap) };
    STATE.with(|s| {
        let mut st = s.borrow_mut();
        let Some(sess) = st.sessions.get_mut(&handle) else {
            return -2;
        };
        let n = sess.in_plain.len().min(cap);
        if n > 0 {
            out[..n].copy_from_slice(&sess.in_plain[..n]);
            sess.in_plain.drain(..n);
            return n as i32;
        }
        if sess.peer_closed { -1 } else { 0 }
    })
}

#[no_mangle]
pub extern "C" fn tls_is_handshaking(handle: u32) -> i32 {
    STATE.with(|s| {
        let st = s.borrow();
        match st.sessions.get(&handle) {
            Some(sess) => i32::from(!sess.handshake_done),
            None => -1,
        }
    })
}

#[no_mangle]
pub extern "C" fn tls_send_close(handle: u32) {
    STATE.with(|s| {
        let mut st = s.borrow_mut();
        if let Some(sess) = st.sessions.get_mut(&handle) {
            sess.want_close = true;
            let _ = sess.step();
        }
    });
}

#[no_mangle]
pub extern "C" fn tls_free(handle: u32) {
    STATE.with(|s| {
        s.borrow_mut().sessions.remove(&handle);
    });
}

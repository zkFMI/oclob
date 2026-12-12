//! Pinned mutual-TLS JSON-RPC 2.0 server for `oclob-pqc-producer` and verified
//! PQC settlement services.
//!
//! Enforces:
//! - Mutual TLS via `ServerTlsConfig` with exact client certificate SHA-256 pinning.
//! - Bounded HTTP header (16 KiB) and request body (4 MiB) reads.
//! - Strict HTTP/1.1 `Content-Length` / chunked decoding with no trailing data.

use crate::network::{ServerTlsConfig, certificate_fingerprint};
use crate::pqc_rpc::decode_http_body;
use serde_json::{Value, json};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::{self, JoinHandle};
use std::time::Duration;

const MAX_REQUEST_HEADER_BYTES: usize = 16 * 1024;
const MAX_REQUEST_BODY_BYTES: usize = 4 * 1024 * 1024;
/// Bounded concurrent connections/handshakes to prevent pre-auth thread exhaustion DoS.
const MAX_CONCURRENT_CONNECTIONS: usize = 16;
/// Strict pre-authentication TLS handshake + mTLS pin timeout before applying the request timeout.
const PRE_AUTH_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

struct ConnectionPermit {
    active: Arc<AtomicUsize>,
}

impl ConnectionPermit {
    fn try_acquire(active: &Arc<AtomicUsize>) -> Option<Self> {
        let mut current = active.load(Ordering::Acquire);
        loop {
            if current >= MAX_CONCURRENT_CONNECTIONS {
                return None;
            }
            match active.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(Self {
                        active: Arc::clone(active),
                    });
                }
                Err(observed) => current = observed,
            }
        }
    }
}

impl Drop for ConnectionPermit {
    fn drop(&mut self) {
        self.active.fetch_sub(1, Ordering::AcqRel);
    }
}

pub struct PinnedTlsJsonRpcServer {
    address: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl PinnedTlsJsonRpcServer {
    pub fn start(
        bind_addr: SocketAddr,
        tls: ServerTlsConfig,
        expected_client_cert_sha256: [u8; 32],
        timeout: Duration,
        handler: impl Fn(String, Value) -> Result<Value, String> + Send + Sync + 'static,
    ) -> Result<Self, String> {
        if expected_client_cert_sha256 == [0u8; 32] {
            return Err("pinned TLS JSON-RPC server requires non-zero client cert digest".into());
        }
        let listener = TcpListener::bind(bind_addr).map_err(|e| e.to_string())?;
        listener
            .set_nonblocking(true)
            .map_err(|e| e.to_string())?;
        let address = listener.local_addr().map_err(|e| e.to_string())?;
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let active_connections = Arc::new(AtomicUsize::new(0));
        let handler = Arc::new(handler);
        let handle = thread::Builder::new()
            .name("oclob-pqc-tls-rpc".into())
            .spawn(move || {
                while !thread_stop.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let Some(permit) = ConnectionPermit::try_acquire(&active_connections)
                            else {
                                // Drop immediately when at concurrency cap without spawning a thread.
                                drop(stream);
                                continue;
                            };
                            let tls = tls.clone();
                            let handler = Arc::clone(&handler);
                            let _ = thread::spawn(move || {
                                let _permit = permit;
                                let _ = serve_one(
                                    stream,
                                    tls,
                                    expected_client_cert_sha256,
                                    timeout,
                                    handler.as_ref(),
                                );
                            });
                        }
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(10));
                        }
                        Err(_) => thread::sleep(Duration::from_millis(25)),
                    }
                }
            })
            .map_err(|e| e.to_string())?;
        Ok(Self {
            address,
            stop,
            handle: Some(handle),
        })
    }

    pub fn address(&self) -> SocketAddr {
        self.address
    }

    pub fn url(&self, host: &str) -> String {
        format!("https://{host}:{}/rpc", self.address.port())
    }
}

impl Drop for PinnedTlsJsonRpcServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(self.address);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn serve_one(
    stream: TcpStream,
    tls: ServerTlsConfig,
    expected_client_cert_sha256: [u8; 32],
    timeout: Duration,
    handler: &(dyn Fn(String, Value) -> Result<Value, String> + Send + Sync),
) -> Result<(), String> {
    let handshake_timeout = PRE_AUTH_HANDSHAKE_TIMEOUT.min(timeout);
    stream
        .set_nonblocking(false)
        .and_then(|_| stream.set_read_timeout(Some(handshake_timeout)))
        .and_then(|_| stream.set_write_timeout(Some(handshake_timeout)))
        .map_err(|e| e.to_string())?;
    let mut tls_stream = tls.acceptor.accept(stream).map_err(|e| e.to_string())?;
    let peer_cert = tls_stream
        .ssl()
        .peer_certificate()
        .ok_or("TLS client omitted certificate")?;
    let peer_der = peer_cert.to_der().map_err(|e| e.to_string())?;
    if certificate_fingerprint(&peer_der) != expected_client_cert_sha256 {
        return Err("TLS client certificate fingerprint mismatch".into());
    }
    // Only grant the full request timeout after mTLS + exact client certificate pin verification.
    tls_stream
        .get_ref()
        .set_read_timeout(Some(timeout))
        .and_then(|_| tls_stream.get_ref().set_write_timeout(Some(timeout)))
        .map_err(|e| e.to_string())?;

    let mut raw = Vec::new();
    let mut buf = [0u8; 8192];
    let mut header_end = None;
    let mut content_length: Option<usize> = None;
    let max_total = MAX_REQUEST_HEADER_BYTES + MAX_REQUEST_BODY_BYTES;
    loop {
        let n = tls_stream.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        if raw.len().saturating_add(n) > max_total {
            return Err("TLS JSON-RPC request exceeded bounded size".into());
        }
        raw.extend_from_slice(&buf[..n]);
        if header_end.is_none() {
            if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                if pos > MAX_REQUEST_HEADER_BYTES {
                    return Err("TLS JSON-RPC header exceeded 16 KiB".into());
                }
                header_end = Some(pos);
                let header = std::str::from_utf8(&raw[..pos]).map_err(|_| "non-UTF8 header")?;
                content_length = header
                    .lines()
                    .find(|l| l.to_ascii_lowercase().starts_with("content-length:"))
                    .and_then(|l| l.split_once(':'))
                    .and_then(|(_, v)| v.trim().parse::<usize>().ok());
            }
        }
        if let (Some(pos), Some(cl)) = (header_end, content_length) {
            if cl > MAX_REQUEST_BODY_BYTES {
                return Err("TLS JSON-RPC Content-Length exceeded 4 MiB".into());
            }
            if raw.len() >= pos + 4 + cl {
                break;
            }
        }
    }
    let sep = header_end.ok_or("incomplete HTTP header")?;
    let header = std::str::from_utf8(&raw[..sep]).map_err(|_| "non-UTF8 header")?;
    let body = decode_http_body(header, &raw[sep + 4..])?;
    let parsed: Value = serde_json::from_slice(&body).map_err(|e| e.to_string())?;
    let id = parsed.get("id").cloned().unwrap_or(json!(1));
    let method = parsed
        .get("method")
        .and_then(Value::as_str)
        .ok_or("JSON-RPC request missing method")?
        .to_owned();
    let params = parsed.get("params").cloned().unwrap_or(json!({}));
    let payload = match handler(method, params) {
        Ok(result) => json!({ "jsonrpc": "2.0", "id": id, "result": result }),
        Err(error) => json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": { "code": -32000, "message": error }
        }),
    };
    let resp_bytes = serde_json::to_vec(&payload).map_err(|e| e.to_string())?;
    let resp_header = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        resp_bytes.len()
    );
    tls_stream
        .write_all(resp_header.as_bytes())
        .and_then(|_| tls_stream.write_all(&resp_bytes))
        .and_then(|_| tls_stream.flush())
        .map_err(|e| e.to_string())
}

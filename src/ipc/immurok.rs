//! Client for the `immurok` daemon Unix socket.
//!
//! The daemon speaks a line oriented text protocol, one request per
//! connection. A fresh `FP:VERIFY` is sent for every biometric gate; results are
//! never cached.

use std::path::{Path, PathBuf};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tracing::{debug, warn};

use crate::config::Config;

/// Request line sent to the daemon.
pub const VERIFY_REQUEST: &[u8] = b"FP:VERIFY\n";

/// Maximum bytes read from a daemon response line.
pub const MAX_RESPONSE_BYTES: usize = 64 * 1024;

/// Result of a biometric verification attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verification {
    /// `OK:MATCH`: the fingerprint matched.
    Verified,
    /// `OK:NO_MATCH`: the fingerprint did not match.
    Denied,
    /// The daemon is missing, refused the peer or replied with an error.
    Unavailable,
    /// No response within the configured timeout.
    Timeout,
}

/// Async client for `/run/immurok/pam.sock`.
#[derive(Debug, Clone)]
pub struct DaemonClient {
    socket_path: PathBuf,
    timeout: Duration,
}

impl DaemonClient {
    /// Creates a client with a timeout expressed in whole seconds.
    #[must_use]
    pub fn new(socket_path: impl Into<PathBuf>, verify_timeout_secs: u64) -> Self {
        Self {
            socket_path: socket_path.into(),
            timeout: Duration::from_secs(verify_timeout_secs),
        }
    }

    /// Creates a client with an explicit timeout (useful for tests).
    #[must_use]
    pub fn with_timeout(socket_path: impl Into<PathBuf>, timeout: Duration) -> Self {
        Self {
            socket_path: socket_path.into(),
            timeout,
        }
    }

    /// Builds a client from the host configuration.
    #[must_use]
    pub fn from_config(config: &Config) -> Self {
        Self::new(config.socket_path(), config.verify_timeout_secs())
    }

    /// Socket path in use.
    #[must_use]
    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Performs one fresh `FP:VERIFY` round trip.
    ///
    /// A transport failure (missing socket, permission denied, reset) maps to
    /// [`Verification::Unavailable`]; an expired deadline maps to
    /// [`Verification::Timeout`]. This function never panics.
    pub async fn verify(&self) -> Verification {
        match tokio::time::timeout(self.timeout, self.attempt()).await {
            Ok(result) => result,
            Err(_) => {
                warn!(
                    socket = %self.socket_path.display(),
                    "daemon verification timed out"
                );
                Verification::Timeout
            }
        }
    }

    async fn attempt(&self) -> Verification {
        let mut stream = match UnixStream::connect(&self.socket_path).await {
            Ok(stream) => stream,
            Err(err) => {
                debug!(
                    socket = %self.socket_path.display(),
                    error = %err,
                    "cannot connect to daemon"
                );
                return Verification::Unavailable;
            }
        };

        if let Err(err) = stream.write_all(VERIFY_REQUEST).await {
            debug!(error = %err, "failed to send FP:VERIFY");
            return Verification::Unavailable;
        }
        if let Err(err) = stream.flush().await {
            debug!(error = %err, "failed to flush FP:VERIFY");
            return Verification::Unavailable;
        }

        match read_line_limited(&mut stream, MAX_RESPONSE_BYTES).await {
            Ok(Some(line)) => classify(&line),
            Ok(None) => {
                debug!("daemon closed the connection without a response");
                Verification::Unavailable
            }
            Err(err) => {
                debug!(error = %err, "failed to read daemon response");
                Verification::Unavailable
            }
        }
    }
}

/// Classifies a daemon response line.
fn classify(line: &[u8]) -> Verification {
    let Ok(text) = std::str::from_utf8(line) else {
        return Verification::Unavailable;
    };
    match text.trim() {
        "OK:MATCH" => Verification::Verified,
        "OK:NO_MATCH" => Verification::Denied,
        other if other.starts_with("DENY:") => Verification::Unavailable,
        other if other.starts_with("ERROR:") => Verification::Unavailable,
        _ => Verification::Unavailable,
    }
}

/// Reads bytes until a newline or EOF, bounded by `limit`.
async fn read_line_limited(
    stream: &mut UnixStream,
    limit: usize,
) -> std::io::Result<Option<Vec<u8>>> {
    let mut collected = Vec::new();
    let mut buffer = [0_u8; 4096];

    loop {
        let read = stream.read(&mut buffer).await?;
        if read == 0 {
            if collected.is_empty() {
                return Ok(None);
            }
            return Ok(Some(collected));
        }

        if let Some(position) = buffer[..read].iter().position(|byte| *byte == b'\n') {
            if collected.len() + position > limit {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "daemon response exceeded 64 KiB",
                ));
            }
            collected.extend_from_slice(&buffer[..position]);
            return Ok(Some(collected));
        }

        collected.extend_from_slice(&buffer[..read]);
        if collected.len() > limit {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "daemon response exceeded 64 KiB",
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::UnixListener;

    async fn read_request(stream: &mut UnixStream) -> Vec<u8> {
        let mut received = Vec::new();
        let mut buffer = [0_u8; 64];
        loop {
            let read = stream.read(&mut buffer).await.expect("read request");
            if read == 0 {
                break;
            }
            received.extend_from_slice(&buffer[..read]);
            if received.contains(&b'\n') {
                break;
            }
        }
        received
    }

    async fn serve_once(
        listener: UnixListener,
        response: Option<&'static [u8]>,
    ) -> tokio::task::JoinHandle<Vec<u8>> {
        tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let received = read_request(&mut stream).await;
            if let Some(bytes) = response {
                stream.write_all(bytes).await.expect("write response");
                stream.flush().await.expect("flush");
            }
            received
        })
    }

    fn socket_path(dir: &tempfile::TempDir, name: &str) -> PathBuf {
        dir.path().join(name)
    }

    #[tokio::test]
    async fn match_returns_verified_and_sends_exact_request() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = socket_path(&dir, "pam.sock");
        let listener = UnixListener::bind(&path).expect("bind");
        let server = serve_once(listener, Some(b"OK:MATCH\n")).await;

        let client = DaemonClient::with_timeout(&path, Duration::from_secs(2));
        assert_eq!(client.verify().await, Verification::Verified);
        assert_eq!(server.await.expect("join"), VERIFY_REQUEST);
    }

    #[tokio::test]
    async fn no_match_returns_denied() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = socket_path(&dir, "pam.sock");
        let listener = UnixListener::bind(&path).expect("bind");
        let _server = serve_once(listener, Some(b"OK:NO_MATCH\n")).await;

        let client = DaemonClient::with_timeout(&path, Duration::from_secs(2));
        assert_eq!(client.verify().await, Verification::Denied);
    }

    #[tokio::test]
    async fn error_response_returns_unavailable() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = socket_path(&dir, "pam.sock");
        let listener = UnixListener::bind(&path).expect("bind");
        let _server = serve_once(listener, Some(b"ERROR:NOT_CONNECTED\n")).await;

        let client = DaemonClient::with_timeout(&path, Duration::from_secs(2));
        assert_eq!(client.verify().await, Verification::Unavailable);
    }

    #[tokio::test]
    async fn deny_response_returns_unavailable() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = socket_path(&dir, "pam.sock");
        let listener = UnixListener::bind(&path).expect("bind");
        let _server = serve_once(listener, Some(b"DENY:NOT_OWNER\n")).await;

        let client = DaemonClient::with_timeout(&path, Duration::from_secs(2));
        assert_eq!(client.verify().await, Verification::Unavailable);
    }

    #[tokio::test]
    async fn garbage_response_returns_unavailable() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = socket_path(&dir, "pam.sock");
        let listener = UnixListener::bind(&path).expect("bind");
        let _server = serve_once(listener, Some(b"hello there\n")).await;

        let client = DaemonClient::with_timeout(&path, Duration::from_secs(2));
        assert_eq!(client.verify().await, Verification::Unavailable);
    }

    #[tokio::test]
    async fn silent_daemon_times_out() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = socket_path(&dir, "pam.sock");
        let listener = UnixListener::bind(&path).expect("bind");
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let _ = read_request(&mut stream).await;
            tokio::time::sleep(Duration::from_secs(5)).await;
        });

        let client = DaemonClient::with_timeout(&path, Duration::from_millis(100));
        assert_eq!(client.verify().await, Verification::Timeout);
        server.abort();
    }

    #[tokio::test]
    async fn oversized_single_chunk_response_is_rejected() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = socket_path(&dir, "pam.sock");
        let listener = UnixListener::bind(&path).expect("bind");

        // A newline in the same read must not bypass the 64 KiB bound.
        let mut payload = vec![b'a'; MAX_RESPONSE_BYTES + 1];
        payload.push(b'\n');
        let response: &'static [u8] = Box::leak(payload.into_boxed_slice());
        let server = serve_once(listener, Some(response)).await;

        let client = DaemonClient::with_timeout(&path, Duration::from_secs(2));
        assert_eq!(client.verify().await, Verification::Unavailable);
        server.await.expect("join");
    }

    #[tokio::test]
    async fn missing_socket_returns_unavailable_immediately() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = socket_path(&dir, "does-not-exist.sock");
        let client = DaemonClient::with_timeout(&path, Duration::from_secs(2));
        assert_eq!(client.verify().await, Verification::Unavailable);
    }

    #[tokio::test]
    async fn permission_denied_maps_to_unavailable() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().expect("tempdir");
        let locked = dir.path().join("locked");
        std::fs::create_dir(&locked).expect("create locked dir");
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000))
            .expect("chmod 000");

        let path = locked.join("pam.sock");
        let client = DaemonClient::with_timeout(&path, Duration::from_secs(2));
        let result = client.verify().await;

        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700))
            .expect("restore perms");

        assert_eq!(result, Verification::Unavailable);
    }

    #[tokio::test]
    async fn immediate_close_maps_to_unavailable() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = socket_path(&dir, "pam.sock");
        let listener = UnixListener::bind(&path).expect("bind");
        let _server = serve_once(listener, None).await;

        let client = DaemonClient::with_timeout(&path, Duration::from_secs(2));
        assert_eq!(client.verify().await, Verification::Unavailable);
    }

    #[tokio::test]
    async fn oversized_response_is_rejected() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = socket_path(&dir, "pam.sock");
        let listener = UnixListener::bind(&path).expect("bind");
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept");
            let _ = read_request(&mut stream).await;
            let chunk = vec![b'A'; 8 * 1024];
            for _ in 0..9 {
                if stream.write_all(&chunk).await.is_err() {
                    return;
                }
            }
        });

        let client = DaemonClient::with_timeout(&path, Duration::from_secs(2));
        assert_eq!(client.verify().await, Verification::Unavailable);
        server.abort();
    }

    #[tokio::test]
    async fn each_verification_opens_a_new_connection() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = socket_path(&dir, "pam.sock");
        let listener = UnixListener::bind(&path).expect("bind");
        let server = tokio::spawn(async move {
            let mut requests = Vec::new();
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().await.expect("accept");
                requests.push(read_request(&mut stream).await);
                stream.write_all(b"OK:MATCH\n").await.expect("write");
                stream.flush().await.expect("flush");
            }
            requests
        });

        let client = DaemonClient::with_timeout(&path, Duration::from_secs(2));
        assert_eq!(client.verify().await, Verification::Verified);
        assert_eq!(client.verify().await, Verification::Verified);

        let requests = server.await.expect("join");
        assert_eq!(requests.len(), 2);
        assert!(requests.iter().all(|request| request == VERIFY_REQUEST));
    }
}

//! IPC client for connecting to egui applications
//!
//! This client handles features that require direct application access:
//! - Screenshots
//! - Coordinate-based input (clicks, drags)
//! - Keyboard input
//! - Scroll events
//!
//! Note: UI tree access and element-based interactions are handled via AT-SPI.

use egui_mcp_protocol::{
    FrameStats, LogEntry, MouseButton, PerfReport, ProtocolError, Request, Response,
    read_response, write_request,
};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tokio::net::UnixStream;
use tokio::net::unix::{OwnedReadHalf, OwnedWriteHalf};
use tokio::sync::Mutex;

/// Cached connection to the egui application
struct CachedConnection {
    reader: OwnedReadHalf,
    writer: OwnedWriteHalf,
}

/// How long one IPC exchange may take before the MCP call fails.
///
/// The read previously had a fixed 30 s budget and no label, so an app that
/// stopped servicing the socket produced a bare "no reply" half a minute later
/// and, worse, tools that call several IPC ops in a row looked hung. Override
/// with `EGUI_MCP_IPC_TIMEOUT_MS` for slow operations. Values below 100 ms are
/// ignored so a typo cannot make every call fail instantly.
const DEFAULT_IPC_TIMEOUT_MS: u64 = 10_000;

/// Connecting to our own Unix socket is local and immediate; a hang here means
/// a stale socket file or an unresponsive app, not slow work.
const CONNECT_TIMEOUT_MS: u64 = 2_000;

fn ipc_timeout() -> Duration {
    std::env::var("EGUI_MCP_IPC_TIMEOUT_MS")
        .ok()
        .and_then(|raw| raw.trim().parse::<u64>().ok())
        .filter(|ms| *ms >= 100)
        .map(Duration::from_millis)
        .unwrap_or(Duration::from_millis(DEFAULT_IPC_TIMEOUT_MS))
}

fn request_label(request: &Request) -> String {
    let full = format!("{request:?}");
    let mut short: String = full.chars().take(80).collect();
    if full.chars().count() > 80 {
        short.push('…');
    }
    short
}

fn timed_out(socket: &Path, request: &Request, elapsed: Duration) -> ProtocolError {
    ProtocolError::Io(std::io::Error::new(
        std::io::ErrorKind::TimedOut,
        format!(
            "no response to {} within {} ms on {} — the app is running but did not service the IPC \
             request (blocked frame, paused repaint, or an unsupported request for the installed \
             egui-mcp-client). The connection was dropped so the next call starts clean; raise \
             EGUI_MCP_IPC_TIMEOUT_MS for slow operations.",
            request_label(request),
            elapsed.as_millis(),
            socket.display()
        ),
    ))
}

fn app_error(message: String) -> ProtocolError {
    ProtocolError::Io(std::io::Error::other(format!(
        "egui app returned an error: {message}"
    )))
}

fn unexpected_response() -> ProtocolError {
    ProtocolError::Io(std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        "egui app sent a response that does not match the request; the connection was dropped to \
         resynchronise. Retry the call.",
    ))
}

/// IPC client for communicating with egui applications
///
/// This client maintains a cached connection to reduce connection overhead.
/// If the connection fails, it automatically reconnects on the next request.
pub struct IpcClient {
    socket_path: PathBuf,
    connection: Mutex<Option<CachedConnection>>,
}

impl IpcClient {
    /// Create a new IPC client with default socket path
    pub fn new() -> Self {
        // Same rule as the client: EGUI_MCP_SOCKET picks the app's socket,
        // else $XDG_RUNTIME_DIR, else the user's private cache dir.
        Self::with_socket_path(std::env::var_os("EGUI_MCP_SOCKET").map(PathBuf::from).unwrap_or_else(Self::default_socket_path))
    }

    /// The fallback half of `egui_mcp_client::socket_path_from_env` (the
    /// server crate does not depend on the client): keep both in sync.
    fn default_socket_path() -> PathBuf {
        let dir = match std::env::var_os("XDG_RUNTIME_DIR") {
            Some(dir) => PathBuf::from(dir),
            None => {
                let base = std::env::var_os("XDG_CACHE_HOME")
                    .map(PathBuf::from)
                    .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".cache")))
                    .unwrap_or_else(std::env::temp_dir);
                base.join("egui-mcp")
            }
        };
        dir.join("egui-mcp.sock")
    }

    /// Create a new IPC client with a custom socket path
    pub fn with_socket_path(socket_path: PathBuf) -> Self {
        Self {
            socket_path,
            connection: Mutex::new(None),
        }
    }

    /// Get or create a connection to the egui application
    async fn get_connection(
        &self,
    ) -> Result<tokio::sync::MutexGuard<'_, Option<CachedConnection>>, ProtocolError> {
        let mut guard = self.connection.lock().await;
        if guard.is_none() {
            let stream = match tokio::time::timeout(
                Duration::from_millis(CONNECT_TIMEOUT_MS),
                UnixStream::connect(&self.socket_path),
            )
            .await
            {
                Ok(Ok(stream)) => stream,
                Ok(Err(e)) => {
                    return Err(ProtocolError::Io(std::io::Error::new(
                        e.kind(),
                        format!(
                            "cannot connect to the egui app socket {}: {e}. Check that the app runs \
                             with egui-mcp-client and uses the same XDG_RUNTIME_DIR.",
                            self.socket_path.display()
                        ),
                    )));
                }
                Err(_) => {
                    return Err(ProtocolError::Io(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        format!(
                            "connecting to the egui app socket {} did not complete within {} ms; the \
                             socket file exists but nothing accepted the connection (stale socket from \
                             an earlier run?).",
                            self.socket_path.display(),
                            CONNECT_TIMEOUT_MS
                        ),
                    )));
                }
            };
            let (reader, writer) = stream.into_split();
            *guard = Some(CachedConnection { reader, writer });
        }
        Ok(guard)
    }

    /// Connect to the egui application and send a request.
    ///
    /// The cached connection is reused. Only a failure before the request
    /// was fully written is retried on a fresh connection: once the app may
    /// have received it, a retry could deliver a click or key press twice.
    /// Every exchange is bounded by `EGUI_MCP_IPC_TIMEOUT_MS` (10 s default).
    async fn send_request(&self, request: &Request) -> Result<Response, ProtocolError> {
        let mut guard = match self.get_connection().await {
            Ok(g) => g,
            Err(e) => {
                *self.connection.lock().await = None;
                return Err(e);
            }
        };
        let started = Instant::now();
        let budget = ipc_timeout();

        let written = match guard.as_mut() {
            Some(conn) => {
                match tokio::time::timeout(budget, write_request(&mut conn.writer, request)).await {
                    Ok(result) => result,
                    Err(_) => {
                        *guard = None;
                        return Err(timed_out(&self.socket_path, request, started.elapsed()));
                    }
                }
            }
            None => Err(ProtocolError::Io(std::io::Error::new(
                std::io::ErrorKind::NotConnected,
                "No connection available",
            ))),
        };
        if let Err(write_error) = written {
            // Not delivered: reconnect once and send again.
            *guard = None;
            let stream = match tokio::time::timeout(
                Duration::from_millis(CONNECT_TIMEOUT_MS),
                UnixStream::connect(&self.socket_path),
            )
            .await
            {
                Ok(Ok(stream)) => stream,
                Ok(Err(e)) => {
                    return Err(ProtocolError::Io(std::io::Error::new(
                        e.kind(),
                        format!(
                            "lost the egui app connection ({write_error}) and reconnecting failed: \
                             {e} ({})",
                            self.socket_path.display()
                        ),
                    )));
                }
                Err(_) => {
                    return Err(ProtocolError::Io(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        format!(
                            "lost the egui app connection ({write_error}) and reconnecting to {} timed \
                             out after {} ms",
                            self.socket_path.display(),
                            CONNECT_TIMEOUT_MS
                        ),
                    )));
                }
            };
            let (reader, writer) = stream.into_split();
            *guard = Some(CachedConnection { reader, writer });
            let conn = guard.as_mut().expect("just set");
            match tokio::time::timeout(budget, write_request(&mut conn.writer, request)).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => {
                    *guard = None;
                    return Err(e);
                }
                Err(_) => {
                    *guard = None;
                    return Err(timed_out(&self.socket_path, request, started.elapsed()));
                }
            }
        }
        let conn = guard.as_mut().expect("connected above");
        let remaining = budget.saturating_sub(started.elapsed());
        match tokio::time::timeout(remaining, read_response(&mut conn.reader)).await {
            Ok(Ok(response)) => Ok(response),
            Ok(Err(e)) => {
                *guard = None;
                Err(e)
            }
            Err(_) => {
                // A late reply would otherwise be read as the answer to the
                // next request, so the stream cannot be reused.
                *guard = None;
                Err(timed_out(&self.socket_path, request, started.elapsed()))
            }
        }
    }

    /// Ping the egui application
    pub async fn ping(&self) -> Result<bool, ProtocolError> {
        let response = self.send_request(&Request::Ping).await?;
        match response {
            Response::Pong => Ok(true),
            Response::Error { message } => {
                tracing::error!("Ping error: {}", message);
                Err(app_error(message))
            }
            _ => Ok(false),
        }
    }

    /// Take a screenshot of the egui application
    /// Returns (base64_data, format)
    pub async fn take_screenshot(&self) -> Result<(String, String), ProtocolError> {
        let response = self.send_request(&Request::TakeScreenshot).await?;
        match response {
            Response::Screenshot { data, format } => Ok((data, format)),
            Response::Error { message } => Err(app_error(message)),
            _ => Err(unexpected_response()),
        }
    }

    /// Click at specific coordinates
    pub async fn click_at(&self, x: f32, y: f32, button: MouseButton) -> Result<(), ProtocolError> {
        let response = self
            .send_request(&Request::ClickAt { x, y, button })
            .await?;
        match response {
            Response::Success => Ok(()),
            Response::Error { message } => Err(app_error(message)),
            _ => Err(unexpected_response()),
        }
    }

    /// Send keyboard input
    pub async fn keyboard_input(&self, key: &str) -> Result<(), ProtocolError> {
        let response = self
            .send_request(&Request::KeyboardInput {
                key: key.to_string(),
            })
            .await?;
        match response {
            Response::Success => Ok(()),
            Response::Error { message } => Err(app_error(message)),
            _ => Err(unexpected_response()),
        }
    }

    /// Scroll at specific coordinates
    pub async fn scroll(
        &self,
        x: f32,
        y: f32,
        delta_x: f32,
        delta_y: f32,
    ) -> Result<(), ProtocolError> {
        let response = self
            .send_request(&Request::Scroll {
                x,
                y,
                delta_x,
                delta_y,
            })
            .await?;
        match response {
            Response::Success => Ok(()),
            Response::Error { message } => Err(app_error(message)),
            _ => Err(unexpected_response()),
        }
    }

    /// Move mouse to specific coordinates
    pub async fn move_mouse(&self, x: f32, y: f32) -> Result<(), ProtocolError> {
        let response = self.send_request(&Request::MoveMouse { x, y }).await?;
        match response {
            Response::Success => Ok(()),
            Response::Error { message } => Err(app_error(message)),
            _ => Err(unexpected_response()),
        }
    }

    /// Drag from one position to another
    pub async fn drag(
        &self,
        start_x: f32,
        start_y: f32,
        end_x: f32,
        end_y: f32,
        button: MouseButton,
    ) -> Result<(), ProtocolError> {
        let response = self
            .send_request(&Request::Drag {
                start_x,
                start_y,
                end_x,
                end_y,
                button,
            })
            .await?;
        match response {
            Response::Success => Ok(()),
            Response::Error { message } => Err(app_error(message)),
            _ => Err(unexpected_response()),
        }
    }

    /// Double click at specific coordinates
    pub async fn double_click(
        &self,
        x: f32,
        y: f32,
        button: MouseButton,
    ) -> Result<(), ProtocolError> {
        let response = self
            .send_request(&Request::DoubleClick { x, y, button })
            .await?;
        match response {
            Response::Success => Ok(()),
            Response::Error { message } => Err(app_error(message)),
            _ => Err(unexpected_response()),
        }
    }

    /// Take a screenshot of a specific region of the egui application
    /// Returns (base64_data, format)
    #[allow(dead_code)]
    pub async fn take_screenshot_region(
        &self,
        x: f32,
        y: f32,
        width: f32,
        height: f32,
    ) -> Result<(String, String), ProtocolError> {
        let response = self
            .send_request(&Request::TakeScreenshotRegion {
                x,
                y,
                width,
                height,
            })
            .await?;
        match response {
            Response::Screenshot { data, format } => Ok((data, format)),
            Response::Error { message } => Err(app_error(message)),
            _ => Err(unexpected_response()),
        }
    }

    /// Highlight an element with a colored border
    pub async fn highlight_element(
        &self,
        x: f32,
        y: f32,
        width: f32,
        height: f32,
        color: [u8; 4],
        duration_ms: u64,
    ) -> Result<(), ProtocolError> {
        let response = self
            .send_request(&Request::HighlightElement {
                x,
                y,
                width,
                height,
                color,
                duration_ms,
            })
            .await?;
        match response {
            Response::Success => Ok(()),
            Response::Error { message } => Err(app_error(message)),
            _ => Err(unexpected_response()),
        }
    }

    /// Clear all highlights
    pub async fn clear_highlights(&self) -> Result<(), ProtocolError> {
        let response = self.send_request(&Request::ClearHighlights).await?;
        match response {
            Response::Success => Ok(()),
            Response::Error { message } => Err(app_error(message)),
            _ => Err(unexpected_response()),
        }
    }

    /// Check if the socket file exists (quick check without connecting)
    pub fn is_socket_available(&self) -> bool {
        self.socket_path.exists()
    }

    /// Get log entries from the egui application
    pub async fn get_logs(
        &self,
        level: Option<String>,
        limit: Option<usize>,
    ) -> Result<Vec<LogEntry>, ProtocolError> {
        let response = self
            .send_request(&Request::GetLogs { level, limit })
            .await?;
        match response {
            Response::Logs { entries } => Ok(entries),
            Response::Error { message } => Err(app_error(message)),
            _ => Err(unexpected_response()),
        }
    }

    /// Clear all logs in the egui application
    pub async fn clear_logs(&self) -> Result<(), ProtocolError> {
        let response = self.send_request(&Request::ClearLogs).await?;
        match response {
            Response::Success => Ok(()),
            Response::Error { message } => Err(app_error(message)),
            _ => Err(unexpected_response()),
        }
    }

    /// Get current frame statistics
    pub async fn get_frame_stats(&self) -> Result<FrameStats, ProtocolError> {
        let response = self.send_request(&Request::GetFrameStats).await?;
        match response {
            Response::FrameStatsResponse { stats } => Ok(stats),
            Response::Error { message } => Err(app_error(message)),
            _ => Err(unexpected_response()),
        }
    }

    /// Start recording performance data
    pub async fn start_perf_recording(&self, duration_ms: u64) -> Result<(), ProtocolError> {
        let response = self
            .send_request(&Request::StartPerfRecording { duration_ms })
            .await?;
        match response {
            Response::Success => Ok(()),
            Response::Error { message } => Err(app_error(message)),
            _ => Err(unexpected_response()),
        }
    }

    /// Get performance report (stops recording)
    pub async fn get_perf_report(&self) -> Result<Option<PerfReport>, ProtocolError> {
        let response = self.send_request(&Request::GetPerfReport).await?;
        match response {
            Response::PerfReportResponse { report } => Ok(report),
            Response::Error { message } => Err(app_error(message)),
            _ => Err(unexpected_response()),
        }
    }
}

impl Default for IpcClient {
    fn default() -> Self {
        Self::new()
    }
}

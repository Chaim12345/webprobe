//! IPC server for handling MCP requests
//!
//! This server handles requests that require direct application access:
//! - Screenshots
//! - Coordinate-based input
//! - Keyboard input
//! - Scroll events

use crate::{McpClient, PendingInput};
use base64::Engine;
use egui_mcp_protocol::{ProtocolError, Request, Response, read_request, write_response};
use std::path::Path;
use std::time::Duration;
use tokio::net::{UnixListener, UnixStream};

/// Bind the egui-mcp Unix socket and restrict it to the owning user.
///
/// A stale socket file is replaced. A socket another live process still
/// accepts is left alone. On Unix the socket file is mode `0o600`. When
/// `XDG_RUNTIME_DIR` is unset and this is the private fallback path, the
/// parent directory is mode `0o700`. `EGUI_MCP_SOCKET` and
/// `$XDG_RUNTIME_DIR/egui-mcp.sock` are not moved.
pub async fn bind_listener(socket_path: &Path) -> Result<UnixListener, ProtocolError> {
    if socket_path.exists() {
        if UnixStream::connect(socket_path).await.is_ok() {
            tracing::warn!(
                "{:?} belongs to another running app; MCP is off here (set EGUI_MCP_SOCKET)",
                socket_path
            );
            return Err(ProtocolError::Io(std::io::Error::new(
                std::io::ErrorKind::AddrInUse,
                format!(
                    "{} is in use by another running app; set EGUI_MCP_SOCKET",
                    socket_path.display()
                ),
            )));
        }
        std::fs::remove_file(socket_path)?;
    }

    if let Some(parent) = socket_path.parent() {
        if !parent.as_os_str().is_empty() {
            #[cfg(unix)]
            if parent_should_be_private(socket_path) {
                restrict_to_owner_dir(parent)?;
            } else {
                std::fs::create_dir_all(parent)?;
            }
            #[cfg(not(unix))]
            std::fs::create_dir_all(parent)?;
        }
    }

    let listener = UnixListener::bind(socket_path)?;
    #[cfg(unix)]
    restrict_socket_to_owner(socket_path)?;
    Ok(listener)
}

/// `true` only for the user-private fallback (no `EGUI_MCP_SOCKET`, no
/// `XDG_RUNTIME_DIR`). Explicit overrides and the XDG runtime dir are left
/// alone so a shared runtime directory is never chmod'd.
#[cfg(unix)]
fn parent_should_be_private(socket_path: &Path) -> bool {
    if std::env::var_os("EGUI_MCP_SOCKET").is_some_and(|v| !v.is_empty())
        || std::env::var_os("XDG_RUNTIME_DIR").is_some_and(|v| !v.is_empty())
    {
        return false;
    }
    socket_path == crate::fallback_socket_path()
}

/// Directory mode `0o700` (owner can traverse, nobody else can).
#[cfg(unix)]
pub fn restrict_to_owner_dir(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    if let Some(parent) = dir.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    match std::fs::DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
}

/// Socket mode `0o600` after bind, so other local users cannot connect.
#[cfg(unix)]
pub fn restrict_socket_to_owner(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
}

/// IPC server that listens for MCP requests
pub struct IpcServer;

impl IpcServer {
    /// Run the IPC server
    pub async fn run(client: McpClient) -> Result<(), ProtocolError> {
        let socket_path = client.socket_path().await;

        // A socket file left by an app that exited is replaced; one that a
        // running app still listens on is not taken over (that used to cut
        // the first app off from its agent). Run a second app with its own
        // EGUI_MCP_SOCKET instead.
        let listener = bind_listener(&socket_path).await?;
        Self::serve(client, listener).await
    }

    /// Serve on a listener the caller already bound. An app that binds with
    /// [`bind_listener`] first knows synchronously whether the socket is its
    /// own before anything can exit.
    pub async fn serve(client: McpClient, listener: UnixListener) -> Result<(), ProtocolError> {
        tracing::info!("IPC server listening on {:?}", listener.local_addr().ok());

        loop {
            match listener.accept().await {
                Ok((stream, _addr)) => {
                    let client = client.clone();
                    tokio::spawn(async move {
                        if let Err(e) = Self::handle_connection(stream, client).await {
                            match e {
                                ProtocolError::ConnectionClosed => {
                                    tracing::debug!("Client disconnected");
                                }
                                _ => {
                                    tracing::error!("Connection error: {}", e);
                                }
                            }
                        }
                    });
                }
                Err(e) => {
                    tracing::error!("Accept error: {}", e);
                }
            }
        }
    }

    /// Handle a single connection
    async fn handle_connection(stream: UnixStream, client: McpClient) -> Result<(), ProtocolError> {
        let (mut reader, mut writer) = stream.into_split();

        loop {
            let request = read_request(&mut reader).await?;
            tracing::debug!("Received request: {:?}", request);
            // Let an idle app pick the request up on its next frame.
            client.wake();

            let response = Self::handle_request(&request, &client).await;
            client.wake();
            tracing::debug!("Sending response: {:?}", response);

            write_response(&mut writer, &response).await?;
        }
    }

    /// Handle a single request
    async fn handle_request(request: &Request, client: &McpClient) -> Response {
        match request {
            Request::Ping => Response::Pong,

            Request::TakeScreenshot => {
                // Request a screenshot and get a receiver (event-driven)
                let rx = client.request_screenshot().await;

                // Wait for the screenshot with timeout (no polling needed)
                match tokio::time::timeout(Duration::from_secs(5), rx).await {
                    Ok(Ok(data)) => Self::screenshot_response(data),
                    Ok(Err(_)) => Response::Error {
                        message: "Screenshot request was cancelled".to_string(),
                    },
                    Err(_) => Response::Error {
                        message: "Screenshot timeout: the egui app did not provide a screenshot within 5 seconds".to_string(),
                    },
                }
            }

            Request::ClickAt { x, y, button } => {
                client
                    .queue_input(PendingInput::Click {
                        x: *x,
                        y: *y,
                        button: *button,
                    })
                    .await;
                Response::Success
            }

            Request::MoveMouse { x, y } => {
                client
                    .queue_input(PendingInput::MoveMouse { x: *x, y: *y })
                    .await;
                Response::Success
            }

            Request::KeyboardInput { key } => {
                client
                    .queue_input(PendingInput::Keyboard { key: key.clone() })
                    .await;
                Response::Success
            }

            Request::Scroll {
                x,
                y,
                delta_x,
                delta_y,
            } => {
                client
                    .queue_input(PendingInput::Scroll {
                        x: *x,
                        y: *y,
                        delta_x: *delta_x,
                        delta_y: *delta_y,
                    })
                    .await;
                Response::Success
            }

            Request::Drag {
                start_x,
                start_y,
                end_x,
                end_y,
                button,
            } => {
                client
                    .queue_input(PendingInput::Drag {
                        start_x: *start_x,
                        start_y: *start_y,
                        end_x: *end_x,
                        end_y: *end_y,
                        button: *button,
                    })
                    .await;
                Response::Success
            }

            Request::DoubleClick { x, y, button } => {
                client
                    .queue_input(PendingInput::DoubleClick {
                        x: *x,
                        y: *y,
                        button: *button,
                    })
                    .await;
                Response::Success
            }

            Request::TakeScreenshotRegion {
                x,
                y,
                width,
                height,
            } => {
                // Request a screenshot and get a receiver (event-driven)
                let rx = client.request_screenshot().await;

                // Wait for the screenshot with timeout (no polling needed)
                match tokio::time::timeout(Duration::from_secs(5), rx).await {
                    Ok(Ok(data)) => {
                        // Crop the screenshot to the specified region
                        match Self::crop_screenshot(&data, *x, *y, *width, *height) {
                            Ok(cropped) => Self::screenshot_response(cropped),
                            Err(e) => Response::Error {
                                message: format!("Failed to crop screenshot: {}", e),
                            },
                        }
                    }
                    Ok(Err(_)) => Response::Error {
                        message: "Screenshot request was cancelled".to_string(),
                    },
                    Err(_) => Response::Error {
                        message: "Screenshot timeout: the egui app did not provide a screenshot within 5 seconds".to_string(),
                    },
                }
            }

            Request::HighlightElement {
                x,
                y,
                width,
                height,
                color,
                duration_ms,
            } => {
                let rect =
                    egui::Rect::from_min_size(egui::pos2(*x, *y), egui::vec2(*width, *height));
                let egui_color =
                    egui::Color32::from_rgba_unmultiplied(color[0], color[1], color[2], color[3]);
                let expires_at = if *duration_ms == 0 {
                    None
                } else {
                    Some(std::time::Instant::now() + std::time::Duration::from_millis(*duration_ms))
                };
                client
                    .add_highlight(crate::Highlight {
                        rect,
                        color: egui_color,
                        expires_at,
                    })
                    .await;
                Response::Success
            }

            Request::ClearHighlights => {
                client.clear_highlights().await;
                Response::Success
            }

            Request::GetLogs { level, limit } => {
                let entries = client.get_logs(level.as_deref(), *limit).await;
                Response::Logs { entries }
            }

            Request::ClearLogs => {
                client.clear_logs().await;
                Response::Success
            }

            Request::GetFrameStats => {
                let stats = client.get_frame_stats().await;
                Response::FrameStatsResponse { stats }
            }

            Request::StartPerfRecording { duration_ms } => {
                client.start_perf_recording(*duration_ms).await;
                Response::Success
            }

            Request::GetPerfReport => {
                let report = client.get_perf_report().await;
                Response::PerfReportResponse { report }
            }
        }
    }

    /// Crop a PNG screenshot to the specified region
    /// A screenshot reply that fits the protocol's 1 MiB message limit: a
    /// larger PNG is scaled down by half until its base64 fits (an oversized
    /// reply used to drop the connection instead of answering).
    fn screenshot_response(png: Vec<u8>) -> Response {
        const BUDGET: usize = egui_mcp_protocol::MAX_MESSAGE_SIZE - 4096;
        let mut png = png;
        for _ in 0..6 {
            let encoded = base64::engine::general_purpose::STANDARD.encode(&png);
            if encoded.len() <= BUDGET {
                return Response::Screenshot {
                    data: encoded,
                    format: "png".to_string(),
                };
            }
            match Self::half_size(&png) {
                Ok(smaller) => png = smaller,
                Err(e) => {
                    return Response::Error {
                        message: format!("Screenshot too large and could not be scaled: {e}"),
                    };
                }
            }
        }
        Response::Error {
            message: "Screenshot too large for the 1 MiB message limit".to_string(),
        }
    }

    fn half_size(png: &[u8]) -> Result<Vec<u8>, String> {
        use image::GenericImageView;
        let img = image::load_from_memory(png).map_err(|e| e.to_string())?;
        let (w, h) = img.dimensions();
        let small = img.resize(
            (w / 2).max(1),
            (h / 2).max(1),
            image::imageops::FilterType::Triangle,
        );
        let mut out = std::io::Cursor::new(Vec::new());
        small
            .write_to(&mut out, image::ImageFormat::Png)
            .map_err(|e| e.to_string())?;
        Ok(out.into_inner())
    }

    fn crop_screenshot(
        png_data: &[u8],
        x: f32,
        y: f32,
        width: f32,
        height: f32,
    ) -> Result<Vec<u8>, String> {
        use image::GenericImageView;
        use std::io::Cursor;

        let x = x as u32;
        let y = y as u32;
        let width = width as u32;
        let height = height as u32;

        // Load image from PNG data
        let img = image::load_from_memory(png_data)
            .map_err(|e| format!("Failed to load image: {}", e))?;

        // Validate crop region
        let (img_width, img_height) = img.dimensions();
        if x >= img_width || y >= img_height {
            return Err(format!(
                "Crop region starts outside image bounds. Image: {}x{}, Region start: ({}, {})",
                img_width, img_height, x, y
            ));
        }

        // Clamp dimensions to image bounds
        let clamped_w = width.min(img_width.saturating_sub(x));
        let clamped_h = height.min(img_height.saturating_sub(y));

        if clamped_w == 0 || clamped_h == 0 {
            return Err("Crop region has zero width or height".to_string());
        }

        // Crop the image
        let cropped = img.crop_imm(x, y, clamped_w, clamped_h);

        // Encode back to PNG
        let mut buf = Vec::new();
        cropped
            .write_to(&mut Cursor::new(&mut buf), image::ImageFormat::Png)
            .map_err(|e| format!("Failed to encode PNG: {}", e))?;

        Ok(buf)
    }
}

#[cfg(all(test, unix))]
mod bind_tests {
    use super::bind_listener;
    use std::os::unix::fs::PermissionsExt;

    #[tokio::test]
    async fn unix_socket_file_mode_is_0600() {
        let dir = std::env::temp_dir().join(format!(
            "egui-mcp-sock-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let path = dir.join("egui-mcp.sock");
        let listener = bind_listener(&path).await.expect("bind");
        let mode = std::fs::metadata(&path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        drop(listener);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn private_dir_mode_is_0700() {
        let dir = std::env::temp_dir().join(format!(
            "egui-mcp-dir-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        super::restrict_to_owner_dir(&dir).expect("chmod");
        let mode = std::fs::metadata(&dir)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700);
        let _ = std::fs::remove_dir_all(dir);
    }
}

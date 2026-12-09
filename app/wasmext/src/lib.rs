//! webprobe_wasmext: the F-25 Wasm extension sandbox (issue #1316, design:
//! `docs/specs/F-25-wasm-extension-sandbox-design.md`).
//!
//! Today this crate owns the extension manifest (`extension.toml`, next to
//! the module) and the load-time verification every Wasm extension passes:
//! strict manifest parse, capability grants checked against the closed set
//! this build knows, module size cap and SHA-256 verified against the
//! manifest at every load. The wasmtime host lands behind a `runtime`
//! feature with a later slice; without it a verified extension loads no
//! further than [`load_verified`].
//!
//! Deny by default: a capability a Wasm extension has is a host import it
//! was linked, and phase 1 links no WASI at all. The manifest's `grants`
//! list is where later capabilities will be declared; a grant this build
//! does not know fails the load, never passes silently.

pub mod manifest;

pub use manifest::{Grant, Manifest, Verified, WasmExtError, load_verified, module_path_for};

/// The manifest file next to the extension's `.wasm` module.
pub const MANIFEST_FILE: &str = manifest::MANIFEST_FILE;

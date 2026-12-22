//! webprobe_wasmext: the F-25 Wasm extension sandbox (issue #1316, design:
//! `docs/specs/F-25-wasm-extension-sandbox-design.md`).
//!
//! This crate owns the extension manifest (`extension.toml`, next to the
//! module), the load-time verification every Wasm extension passes (strict
//! manifest parse, capability grants checked against the closed set this
//! build knows, module size cap and SHA-256 verified against the manifest
//! at every load) and, behind the `runtime` feature, the wasmtime host that
//! runs a verified module. Without `runtime` a verified extension loads no
//! further than [`load_verified`].
//!
//! Deny by default: a capability a Wasm extension has is a host import it
//! was linked, and phase 1 links no WASI at all. The manifest's `grants`
//! list is where later capabilities will be declared; a grant this build
//! does not know fails the load, never passes silently.

pub mod manifest;

#[cfg(feature = "runtime")]
pub mod attack;
#[cfg(feature = "runtime")]
pub mod engine;
#[cfg(feature = "runtime")]
pub mod host;

pub use manifest::{Grant, Manifest, Verified, WasmExtError, load_verified, module_path_for};

#[cfg(feature = "runtime")]
pub use engine::{IMPORT_MODULE, new_engine};
#[cfg(feature = "runtime")]
pub use host::{Host, Issue, LoadError, Outcome, PassiveCheck};

/// The manifest file next to the extension's `.wasm` module.
pub const MANIFEST_FILE: &str = manifest::MANIFEST_FILE;

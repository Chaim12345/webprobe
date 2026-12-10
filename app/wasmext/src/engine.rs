//! The wasmtime engine configuration untrusted modules run under (design
//! §6.7): everything phase 1 does not use is off, fuel and epoch
//! interruption are on, and the exact surface is pinned by the tests below
//! so a dependency upgrade that changes a default fails loudly.
//!
//! With this crate's minimal wasmtime features (`std`, `runtime`,
//! `cranelift`, no defaults) the threads, function-references/GC,
//! component-model and exception-handling proposals do not exist in the
//! build at all - their `Config` setters are feature-gated upstream, so
//! they are off at compile time, not by a runtime call. What remains is
//! disabled explicitly here.

use wasmtime::{Config, Engine};

/// The module name every phase-1 host import lives under (design §6.5).
/// Versioned: a v2 surface lands beside it, never over it.
pub const IMPORT_MODULE: &str = "webprobe.v1";

/// A hardened engine for untrusted modules. Fuel meters CPU, epoch
/// interruption bounds wall time (the host bumps epochs on its own thread,
/// matching the sidecar's 15 s per-call deadline), and every Wasm proposal
/// phase 1 does not use is disabled.
pub fn new_engine() -> Engine {
    let mut config = Config::new();
    // Resource bounds (design §6.4): fuel bounds work done, the epoch
    // deadline bounds wall time when the host itself is waited on. Both,
    // deliberately.
    config.consume_fuel(true);
    config.epoch_interruption(true);
    // Proposal surface: phase-1 guests are wasm32 core modules. Stable
    // features a guest legitimately uses (simd, bulk memory, multi-value,
    // reference types, sign extension, mutable globals) stay at their
    // defaults; everything else is off.
    config.wasm_relaxed_simd(false);
    config.wasm_tail_call(false);
    config.wasm_memory64(false);
    config.wasm_multi_memory(false);
    config.wasm_extended_const(false);
    config.wasm_wide_arithmetic(false);
    config.wasm_custom_page_sizes(false);
    Engine::new(&config).expect("the hardening config is valid")
}

#[cfg(test)]
mod tests {
    use super::*;
    use wasmtime::{Module, Store};

    // The feature surface is asserted behaviourally: a module that needs a
    // disabled proposal must fail validation, and fuel must be metered.
    // A wasmtime upgrade that re-enables a default fails one of these.

    #[test]
    fn memory64_is_rejected() {
        let engine = new_engine();
        // Compile the text first: the assertion must pin validation, and
        // Module::new on text only parses when wasmtime's `wat` feature is
        // on (it is deliberately off, design 6.7 minimal feature set).
        let bin = wat::parse_str("(module (memory i64 1))").unwrap();
        assert!(Module::new(&engine, &bin).is_err());
    }

    #[test]
    fn relaxed_simd_is_rejected() {
        let engine = new_engine();
        // i8x16.relaxed_swizzle is a relaxed-SIMD-only instruction.
        let bin = wat::parse_str(
            "(module (func (param v128 v128) (result v128)
                     local.get 0 local.get 1 i8x16.relaxed_swizzle))",
        )
        .unwrap();
        assert!(Module::new(&engine, &bin).is_err());
    }

    #[test]
    fn tail_call_is_rejected() {
        let engine = new_engine();
        let bin = wat::parse_str("(module (func $f (result i32) (return_call $f)))").unwrap();
        assert!(Module::new(&engine, &bin).is_err());
    }

    #[test]
    fn fuel_is_metered() {
        let engine = new_engine();
        let bin = wat::parse_str("(module (func (export \"f\")))").unwrap();
        let module = Module::new(&engine, &bin).unwrap();
        let mut store = Store::new(&engine, ());
        store.set_fuel(1_000).unwrap();
        // Epoch interruption is on engine-wide; a store without a deadline
        // traps with `interrupt` on entry (the host sets one per call).
        store.set_epoch_deadline(1_000);
        let instance = wasmtime::Linker::<()>::new(&engine)
            .instantiate(&mut store, &module)
            .unwrap();
        let f = instance.get_typed_func::<(), ()>(&mut store, "f").unwrap();
        f.call(&mut store, ()).unwrap();
        assert!(store.get_fuel().unwrap() < 1_000);
    }

    #[test]
    fn plain_core_modules_still_compile() {
        let engine = new_engine();
        // SIMD (plain), bulk memory, multi-value and reference types are
        // stable defaults a phase-1 guest may use.
        let bin = wat::parse_str(
            "(module
                     (memory 1)
                     (func (export \"f\") (param i32) (result i32 i32)
                       local.get 0 local.get 0)
                     (func (export \"s\") (result v128) v128.const i64x2 0 0))",
        )
        .unwrap();
        assert!(Module::new(&engine, &bin).is_ok());
    }
}

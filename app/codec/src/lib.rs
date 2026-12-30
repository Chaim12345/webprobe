//! webprobe-codec: HTTP wire codec (body framing and transfer/content
//! coding) plus the text decoder operations, extracted from webprobe-core
//! and webprobe-support (crate split phase 1). Pure helpers with no
//! dependency on the engine or the app; depends only on webprobe-support
//! and std, keeping the crate graph acyclic.

pub mod arg_ops;
pub mod codec;
pub mod decoder_ops;
pub mod plain_body;
pub mod steps;
mod text_ops;

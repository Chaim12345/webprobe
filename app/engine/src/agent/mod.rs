//! The agentic task engine (F-22 D1, Route A): a bounded frontier loop
//! inside WebProbe, feature-gated behind the engine's `agent` feature.
//! Built in slices: the call schema, rails, journal and tools landed
//! earlier; this slice carries the turn loop and the steering channel.
//! The task-kind wiring lands next.

pub mod call;
pub mod journal;
pub mod r#loop;
pub mod rails;
pub mod steering;
pub mod tools;

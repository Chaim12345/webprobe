//! The agentic task engine (F-22 D1, Route A): a bounded frontier loop
//! inside WebProbe, feature-gated behind the engine's `agent` feature.
//! The call schema, rails, journal, v1 tools, turn loop, steering
//! channel and TaskKind::Agent wiring are all in; the Dashboard card is
//! D2's lane.

pub mod call;
pub mod journal;
pub mod r#loop;
pub mod rails;
pub mod steering;
pub mod tools;

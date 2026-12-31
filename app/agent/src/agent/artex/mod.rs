//! Native ARTEX-style agent: the Go ARTEX planner/worker architecture on
//! norma's native-tool-calling loop, adopted and customised for WebProbe.
//!
//! Three roles share one exploration graph:
//! - the **planner** is woken when the graph changes, reads the overview,
//!   judges the goals and emits 0..N intents (it never probes itself);
//! - a **worker** claims one intent, probes with WebProbe's scope-checked
//!   tools, writes facts/findings back and stops;
//! - the **main agent** is the human interface: it answers questions and
//!   steers with hints, goals, constraints and direct intents.
//!
//! The graph is project-local JSON; assets are WebProbe proxy history;
//! network steps reuse `agent.send_one`, `intruder.attack` and
//! `scanner.passive` under the task's `ScopeRules`.

pub mod authz;
pub mod calls;
pub mod catalog;
pub mod collection_runs;
pub mod collections;
pub mod coordinator;
pub mod crawled_ops;
pub mod csrf_ops;
pub mod cve_ops;
pub mod fast_send;
pub mod graph;
pub mod graphql;
pub mod jwt_ops;
pub mod model;
pub mod ops;
pub mod render;
pub mod roles;
pub mod sensitive_ops;
pub mod session;
pub mod short_names_ops;
pub mod smuggling;
pub mod suite;
pub mod tools;
pub mod viewstate_ops;

#[cfg(test)]
mod calls_tests;
#[cfg(test)]
mod convert_tests;
#[cfg(test)]
mod tests;

//! The API client: collections, their runner and scripts, the API workbench,
//! GraphQL and the authorization matrix, above the parts of the engine they
//! send with, so that a change here does not compile those again.
//! `webprobe-engine` re-exports the modules.

// The names the files know the engine by.
use webprobe_engine_base::{
    authn, crawl, discovery, intruder_run, log_expr, macros, net, param_discovery, resource_pool,
    scan, signing, subdomains, tasks,
};

pub mod api_client;
pub mod api_defs;
pub mod api_workbench;
pub mod authz;
pub mod collection_security;
pub mod graphql;

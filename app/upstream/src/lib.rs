//! webprobe_upstream: extracted from webprobe-core (crate split).

pub mod config;
pub mod ntlm;
pub mod proxy_login;
#[cfg(test)]
mod proxy_login_tests;
pub mod upstream;

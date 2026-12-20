//! The Search window: query, options and results.
//! Owned as one value of `App`.

use crate::*;

#[derive(Default)]
pub struct SearchView {
    /// Burp's Search window and Event log window.
    pub open: bool,
    pub query: String,
    pub case: bool,
    pub results: Vec<analysis::SearchHit>,
}

//! The rows of a history in memory: index rows with a handle to the rest of
//! each item, in blocks that are shared until they change. So a copy of a
//! history as it is at one moment ([`Shot`]) costs a handle for every
//! thousand rows, and a change copies one block at most.

use super::Entry;
use super::index::{Chunk, IndexRow, Line, ROWS, Strings, Types};
use super::record::{FiledRecords, Record};
use crate::rows::{self, List, Numbered};
use std::collections::HashSet;
use std::ops::{Deref, Range};
use std::sync::Arc;
use webprobe_support::body::{Bodies, Body, Unreadable};
use webprobe_support::hist::{HistEntry, HistSource, Listed, Timing};

#[derive(Clone)]
struct Block {
    lines: Chunk,
    records: Vec<Record>,
}

/// An item of the history: what tables show of it is in memory
/// ([`IndexRow`] and the methods here); the messages, the title, the cookies
/// and the note are read from the store when asked for.
///
/// For the length of a frame or a walk, not to be kept: it holds on to its
/// whole block, and while it does a change of the block copies it. Keep the
/// id, or the [`Entry`].
#[derive(Clone)]
pub struct Row {
    block: Arc<Block>,
    at: u32,
}

impl Deref for Row {
    type Target = IndexRow;
    fn deref(&self) -> &IndexRow {
        self.block.lines.row(self.at as usize)
    }
}

impl Numbered for Row {
    fn number(&self) -> u64 {
        self.id
    }
}

impl Row {
    fn line(&self) -> Line<'_> {
        self.block.lines.at(self.at as usize)
    }

    fn record(&self) -> &Record {
        &self.block.records[self.at as usize]
    }

    /// The types of the response, which is not read for them.
    pub(super) fn types(&self) -> Types {
        Types::known(self.mime, self.line().content_type().into())
    }

    /// The whole item, its messages as handles into the store.
    pub fn entry(&self) -> Entry {
        Arc::new(self.record().entry(self.line()))
    }

    /// Whether everything of the item can be had without waiting. Not so for a
    /// moment after a project was opened: the rows are there first, and the
    /// titles, notes and messages' names come after ([`Self::entry`] and
    /// they read the piece they need from the file).
    pub fn is_in(&self) -> bool {
        self.record().is_in()
    }

    /// The item for a table in a frame, which does not wait: while
    /// [`Self::is_in`] is false, without title, cookies, note and messages.
    pub fn listed(&self) -> Entry {
        if self.is_in() {
            self.entry()
        } else {
            Arc::new(Record::listed(self.line()))
        }
    }

    /// A value that changes when anything of the item does that a project
    /// saves. No message is read for it: an edit writes another record.
    pub fn mark(&self) -> u64 {
        use std::hash::{Hash as _, Hasher as _};
        let mut h = std::hash::DefaultHasher::new();
        (self.id, self.ts, self.method(), self.host(), self.path()).hash(&mut h);
        (self.status(), self.ip(), self.port, self.https).hash(&mut h);
        (self.edited, self.highlight, self.listener_port, self.source).hash(&mut h);
        self.record().name(&mut h);
        h.finish()
    }

    pub fn request(&self) -> Body {
        self.record().request()
    }

    pub fn response(&self) -> Option<Body> {
        self.record().response()
    }

    /// The request before rules or extensions changed it, when they did.
    pub fn original_request(&self) -> Option<Body> {
        self.record().original_request()
    }

    pub fn original_response(&self) -> Option<Body> {
        self.record().original_response()
    }

    pub fn method(&self) -> &str {
        self.line().method()
    }

    pub fn host(&self) -> &str {
        self.line().host()
    }

    pub fn path(&self) -> &str {
        self.line().path()
    }

    pub fn status(&self) -> &str {
        self.line().status()
    }

    pub fn extension(&self) -> &str {
        self.line().extension()
    }

    pub fn ip(&self) -> &str {
        self.line().ip()
    }

    pub fn resp_len(&self) -> usize {
        self.line().resp_len()
    }
}

impl Listed for Row {
    fn id(&self) -> u64 {
        self.id
    }
    fn ts(&self) -> u64 {
        self.ts
    }
    fn method(&self) -> &str {
        self.method()
    }
    fn host(&self) -> &str {
        self.host()
    }
    fn port(&self) -> u16 {
        self.port
    }
    fn https(&self) -> bool {
        self.https
    }
    fn path(&self) -> &str {
        self.path()
    }
    fn status(&self) -> &str {
        self.status()
    }
    fn extension(&self) -> &str {
        self.extension()
    }
    fn ip(&self) -> &str {
        self.ip()
    }
    fn resp_len(&self) -> usize {
        self.resp_len()
    }
    fn has_response(&self) -> bool {
        self.has_response
    }
    fn mime_code(&self) -> u16 {
        self.mime
    }
    fn content_type(&self) -> String {
        self.line().content_type().into()
    }
    fn params(&self) -> bool {
        self.params
    }
    fn edited(&self) -> bool {
        self.edited
    }
    fn audited(&self) -> bool {
        self.audited
    }
    fn listener_port(&self) -> u16 {
        self.listener_port
    }
    fn diffs(&self) -> Option<u32> {
        self.line().diffs()
    }
    fn highlight(&self) -> Option<u8> {
        self.highlight
    }
    fn source(&self) -> HistSource {
        self.source
    }
    fn title(&self) -> String {
        if self.has_title {
            self.record().title()
        } else {
            String::new()
        }
    }
    fn cookies(&self) -> String {
        if self.has_cookies {
            self.record().cookies()
        } else {
            String::new()
        }
    }
    fn note(&self) -> Option<String> {
        self.has_note.then(|| self.record().note()).flatten()
    }
    fn timing(&self) -> Option<Timing> {
        self.record().timing()
    }
}

/// An item worked out and written to the store, to be put in its place.
pub(super) struct Ready {
    entry: HistEntry,
    types: Types,
    record: Record,
}

impl Ready {
    pub(super) fn of(entry: HistEntry) -> Self {
        Ready {
            types: Types::of(&entry),
            record: Record::of(&entry),
            entry,
        }
    }

    /// [`Self::of`] an entry whose response has these types.
    pub(super) fn with(entry: HistEntry, types: Types) -> Self {
        Ready {
            types,
            record: Record::of(&entry),
            entry,
        }
    }

    pub(super) fn entry(&self) -> &HistEntry {
        &self.entry
    }
}

/// The rows, oldest first.
#[derive(Clone, Default)]
pub(crate) struct Blocks {
    strings: Arc<Strings>,
    blocks: Vec<Arc<Block>>,
    /// The place of each block's first row.
    starts: Vec<usize>,
    len: usize,
}

impl List for Blocks {
    type Row = Row;

    fn count(&self) -> usize {
        self.len
    }

    fn number_at(&self, at: usize) -> u64 {
        let (block, at) = self.place(at);
        self.blocks[block].lines.row(at).id
    }

    fn take(&self, range: Range<usize>) -> Vec<Row> {
        let mut out = Vec::with_capacity(range.len());
        let mut next = range.start;
        while next < range.end {
            let (n, from) = self.place(next);
            let block = &self.blocks[n];
            let upto = block.records.len().min(from + (range.end - next));
            out.extend((from..upto).map(|at| Row {
                block: block.clone(),
                at: at as u32,
            }));
            next += upto - from;
        }
        out
    }
}

impl Blocks {
    /// The block with row `at`, which must be there, and its place in it.
    fn place(&self, at: usize) -> (usize, usize) {
        let block = self.starts.partition_point(|start| *start <= at) - 1;
        (block, at - self.starts[block])
    }

    pub(super) fn row(&self, at: usize) -> Row {
        let (block, at) = self.place(at);
        Row {
            block: self.blocks[block].clone(),
            at: at as u32,
        }
    }

    pub(super) fn index_of(&self, id: u64) -> Option<usize> {
        rows::index_of(self, id)
    }

    /// The block the next row goes into.
    fn open_block(&mut self) -> &mut Block {
        if self.blocks.last().is_none_or(|b| b.records.len() >= ROWS) {
            self.starts.push(self.len);
            self.blocks.push(Arc::new(Block {
                lines: Chunk::new(self.strings.clone()),
                records: Vec::new(),
            }));
        }
        let last = self.blocks.len() - 1;
        Arc::make_mut(&mut self.blocks[last])
    }

    pub(super) fn push(&mut self, item: &Ready) {
        let block = self.open_block();
        block.lines.push_with(&item.entry, &item.types);
        block.records.push(item.record.clone());
        self.len += 1;
    }

    fn push_copy(&mut self, row: &Row) {
        let block = self.open_block();
        block.lines.push_copy(row.line());
        block.records.push(row.record().clone());
        self.len += 1;
    }

    /// Add a block as it is.
    fn push_block(&mut self, block: Arc<Block>) {
        self.starts.push(self.len);
        self.len += block.records.len();
        self.blocks.push(block);
    }

    /// The rows of a project's index: its chunks, whose strings are among the
    /// same ones. What [`super::encode_records`] wrote of each is asked of
    /// `bodies` by its number. `None` when the strings are not the same.
    pub(super) fn of_index(chunks: Vec<Chunk>, bodies: &Arc<dyn Bodies>) -> Option<Self> {
        let mut out = Blocks::default();
        if let Some(first) = chunks.first() {
            out.strings = first.strings().clone();
        }
        for (n, lines) in chunks.into_iter().enumerate() {
            if !Arc::ptr_eq(lines.strings(), &out.strings) {
                return None;
            }
            let block = Arc::new(FiledRecords::new(bodies.clone(), n));
            let records = (0..lines.len() as u32)
                .map(|at| Record::Filed {
                    block: block.clone(),
                    at,
                })
                .collect();
            out.push_block(Arc::new(Block { lines, records }));
        }
        Some(out)
    }

    /// Empty, for the rows of these to go into.
    fn emptied(&self) -> Self {
        Blocks {
            strings: self.strings.clone(),
            ..Default::default()
        }
    }

    pub(super) fn set(&mut self, at: usize, item: Ready) {
        let (n, at) = self.place(at);
        let block = Arc::make_mut(&mut self.blocks[n]);
        block.lines.set(at, &item.entry, &item.types);
        block.records[at] = item.record;
    }

    /// Give the rows of `host` without an address the address `ip`; whether
    /// there were any.
    pub(super) fn fill_ip(&mut self, host: &str, ip: &str) -> bool {
        let (host, ip) = (self.strings.number(host), self.strings.number(ip));
        let mut found = false;
        for block in &mut self.blocks {
            if block.lines.lacks_ip(host) {
                Arc::make_mut(block).lines.set_ip(host, ip);
                found = true;
            }
        }
        found
    }

    /// Take the rows `pick` selects out, each with the place it had. Blocks
    /// without one stay as they are.
    pub(super) fn remove(&mut self, mut pick: impl FnMut(&Row) -> bool) -> Vec<(usize, Row)> {
        let mut left = self.emptied();
        let mut removed = Vec::new();
        for (block, start) in self.blocks.iter().zip(&self.starts) {
            let rows = (0..block.records.len()).map(|at| Row {
                block: block.clone(),
                at: at as u32,
            });
            let (gone, kept): (Vec<_>, Vec<_>) = rows
                .enumerate()
                .map(|(at, row)| (start + at, row))
                .partition(|(_, row)| pick(row));
            if gone.is_empty() {
                left.push_block(block.clone());
            } else {
                kept.iter().for_each(|(_, row)| left.push_copy(row));
                removed.extend(gone);
            }
        }
        if !removed.is_empty() {
            *self = left;
        }
        removed
    }

    /// Put rows back, each at the place it had, or behind the last one.
    pub(super) fn restore(&mut self, rows: Vec<(usize, Row)>) {
        let mut out = self.emptied();
        let mut rows = rows.into_iter().peekable();
        for block in &self.blocks {
            let n = block.records.len();
            if rows.peek().is_none_or(|(at, _)| *at >= out.len + n) {
                out.push_block(block.clone());
                continue;
            }
            for at in 0..n {
                while let Some((_, row)) = rows.next_if(|(at, _)| *at <= out.len) {
                    out.push_copy(&row);
                }
                out.push_copy(&Row {
                    block: block.clone(),
                    at: at as u32,
                });
            }
        }
        rows.for_each(|(_, row)| out.push_copy(&row));
        *self = out;
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = Row> {
        self.blocks.iter().flat_map(|block| {
            (0..block.records.len()).map(move |at| Row {
                block: block.clone(),
                at: at as u32,
            })
        })
    }

    pub(super) fn ids(&self) -> impl Iterator<Item = u64> {
        let lines = self.blocks.iter().flat_map(|b| b.lines.lines());
        lines.map(|line| line.id)
    }

    pub(super) fn tool_rows(&self) -> usize {
        let lines = self.blocks.iter().flat_map(|b| b.lines.lines());
        lines.filter(|line| !line.source.is_proxy()).count()
    }

    pub(super) fn max_id(&self) -> u64 {
        self.ids().max().unwrap_or(0)
    }
}

/// A history as it was at one moment. Cheap to take: the rows are shared.
#[derive(Clone, Default)]
pub struct Shot(pub(super) Blocks);

impl Shot {
    pub fn len(&self) -> usize {
        self.0.len
    }

    pub fn is_empty(&self) -> bool {
        self.0.len == 0
    }

    /// The rows, oldest first.
    pub fn rows(&self) -> impl Iterator<Item = Row> {
        self.0.iter()
    }

    /// The row at a place.
    pub fn at(&self, at: usize) -> Option<Row> {
        (at < self.len()).then(|| self.0.row(at))
    }

    /// Have everything of the rows but their messages in, or say why that cannot
    /// be: for a writer, which must not take what is missing for empty.
    pub fn read_in(&self) -> Result<(), Unreadable> {
        let records = self.0.blocks.iter().flat_map(|block| &block.records);
        records.into_iter().try_for_each(Record::read_in)
    }

    /// Bring the rows up to date with what a recovery log says: the rows
    /// `removed` (or all, when `cleared`) went, and then each of `put` came or
    /// was changed. Returns how many came.
    pub fn catch_up(
        &mut self,
        cleared: bool,
        removed: &HashSet<u64>,
        put: impl IntoIterator<Item = HistEntry>,
    ) -> usize {
        if cleared {
            self.0 = self.0.emptied();
        } else if !removed.is_empty() {
            self.0.remove(|row| removed.contains(&row.id));
        }
        let before = self.len();
        let old = self.0.clone();
        for entry in put {
            let entry = Ready::of(entry);
            match old.index_of(entry.entry().id) {
                Some(at) => self.0.set(at, entry),
                None => self.0.push(&entry),
            }
        }
        self.len() - before
    }

    /// Keep the rows `keep` accepts, here and not in the history.
    pub fn retain(&mut self, mut keep: impl FnMut(&Row) -> bool) {
        self.0.remove(|row| !keep(row));
    }

    /// The rows of a range of places, as far as there are any.
    pub fn rows_in(&self, range: Range<usize>) -> Vec<Row> {
        let end = range.end.min(self.len());
        self.0.take(range.start.min(end)..end)
    }

    /// The whole items, oldest first, each made when it is asked for.
    pub fn entries(&self) -> impl Iterator<Item = Entry> {
        self.rows().map(|row| row.entry())
    }

    pub fn row(&self, id: u64) -> Option<Row> {
        self.0.index_of(id).map(|at| self.0.row(at))
    }

    pub fn entry(&self, id: u64) -> Option<Entry> {
        self.row(id).map(|row| row.entry())
    }
}

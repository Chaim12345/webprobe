//! Notes and highlights of history items the base already holds.

use std::borrow::Cow;
use std::collections::HashMap;

use webprobe_support::hist::HistEntry;

use super::{
    BurpExportError, BurpMark, COMMENT, Context, ExportReport, Fields, ITEM_LAYOUT,
    ProjectBurpOrigin, Target, Traffic, ptr,
};

const HIGHLIGHT: u8 = 13;
const NOTES: u8 = 27;

impl Target<'_> {
    /// Write the notes and highlights that differ from what the base had
    /// when it was imported or written.
    pub(super) fn annotate(
        &mut self,
        history: Traffic<'_>,
        held: &ProjectBurpOrigin,
        context: &Context,
        report: &mut ExportReport,
    ) -> Result<(), BurpExportError> {
        let marks: HashMap<u64, &BurpMark> = held.marks.iter().map(|m| (m.id, m)).collect();
        // An origin from an earlier build has no numbers and no marks: which
        // row is which item, and what changed, is not known.
        if held.numbers.is_empty() {
            let mut imported = history.imported(held).into_iter();
            if imported.any(|at| {
                let entry = history.entry(at);
                entry.is_some_and(|e| !BurpMark::of(&e).is_plain())
            }) {
                report.notes.push(
                    "Changed notes and highlights are not written: this project was imported by an earlier version, which did not record them (import the file again)"
                        .to_string(),
                );
            }
            return Ok(());
        }
        let mut changed: HashMap<i32, (Cow<HistEntry>, BurpMark)> = HashMap::new();
        let imported = history.imported(held).into_iter();
        for entry in imported.filter_map(|at| history.entry(at)) {
            let was = marks.get(&entry.id).map_or(
                BurpMark {
                    id: entry.id,
                    ..Default::default()
                },
                |m| **m,
            );
            if BurpMark::of(&entry) == was {
                continue;
            }
            match held.number_of(entry.id).and_then(|n| i32::try_from(n).ok()) {
                Some(number) => {
                    changed.insert(number, (entry, was));
                }
                None => report.leave_out("note or highlight of a row that is no item of Burp's"),
            }
        }
        if changed.is_empty() {
            return Ok(());
        }
        let proxy = self.child(&context.root, 1)?;
        let list = self.pointer(&proxy, 0)?;
        for index in 0..self.paged_size(list)? {
            let at = self.paged_item(list, index)?;
            if at == 0 {
                continue;
            }
            let item = self.record(at)?;
            let number = self.field(&item, 0)?;
            let number = self.i32(number)?;
            if let Some((entry, was)) = changed.remove(&number) {
                self.mark_item(at, item, &entry, was, context)?;
                report.annotated += 1;
                if changed.is_empty() {
                    break;
                }
            }
        }
        for _ in changed {
            report.leave_out("note or highlight of an item the base no longer has");
        }
        Ok(())
    }

    fn mark_item(
        &mut self,
        at: u64,
        mut item: Fields,
        entry: &HistEntry,
        was: BurpMark,
        context: &Context,
    ) -> Result<(), BurpExportError> {
        let now = BurpMark::of(entry);
        let missing: Vec<(u8, Vec<u8>)> = [(HIGHLIGHT, vec![0]), (NOTES, ptr(0))]
            .into_iter()
            .filter(|(id, _)| !item.contains_key(id))
            .collect();
        if !missing.is_empty() {
            item = self.grow_record(at, &missing)?;
        }
        if now.highlight != was.highlight {
            let at = self.field(&item, HIGHLIGHT)?;
            self.put(at, &[entry.highlight.map_or(0, |h| h.min(8) + 1)])?;
        }
        if now.note != was.note {
            // A new comment record, never a change to the old one's text: a
            // chunk may be one Burp has given to another comment since.
            let text = entry.note.as_deref().unwrap_or_default();
            let notes = self.new_notes(text, context.pool)?;
            let at = self.field(&item, NOTES)?;
            self.put(at, &notes)?;
            // The plain form, which Burp reads when the other is null.
            if let Some(plain) = item.get(&COMMENT) {
                self.put(*plain, &ptr(0))?;
            }
        }
        Ok(())
    }

    /// Write the history record at `at` again with `added` fields and leave
    /// a forward pointer in its place, as Burp does with a record from before
    /// a field existed. Burp follows one pointer, not a chain: a record that
    /// has moved gets its new address where its first one is.
    pub(super) fn grow_record(
        &mut self,
        at: u64,
        added: &[(u8, Vec<u8>)],
    ) -> Result<Fields, BurpExportError> {
        let from = self.resolve(at)?;
        let [variant, version] = [self.u8(from + 1)?, self.u8(from + 2)?];
        let table = self.table(from)?;
        let mut values = Vec::new();
        for (id, start) in &table {
            let next = table.iter().map(|(_, s)| *s).filter(|s| s > start).min();
            let known = ITEM_LAYOUT.iter().find(|(i, _)| i == id);
            let width = match (next, known) {
                (Some(next), _) => next - start,
                (None, Some((_, width))) => *width as u64,
                (None, None) if *id == COMMENT => 8,
                (None, None) => 0,
            };
            if !(1..=8).contains(&width) {
                return Err(self.damaged("a history record cannot be extended"));
            }
            self.live(*start, width)?;
            values.push((*id, self.get(*start, width as usize)?));
        }
        values.extend(added.iter().cloned());
        // The pointer takes nine bytes: two fields or more are never less.
        if table.len() < 2 || values.len() > 79 {
            return Err(self.damaged("a history record cannot be extended"));
        }
        let new = self.new_record(variant, &values)?;
        self.put(new + 2, &[version])?;
        self.live(at, 9)?;
        let flags = self.u8(at)?;
        self.put(at + 1, &ptr(new))?;
        self.put(at, &[flags | 1])?;
        self.record(new)
    }
}

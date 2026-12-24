//! What a view shows of files: read when the view comes up and every few
//! seconds while it stays, not at every frame. A file may be on a network
//! folder (#1883), and a library may hold hundreds of them (#1876).

use std::any::Any;
use std::sync::Arc;
use std::time::{Duration, Instant};

const EVERY: Duration = Duration::from_secs(5);

struct Seen<T> {
    at: Instant,
    pass: u64,
    what: Arc<T>,
}

impl<T> Clone for Seen<T> {
    fn clone(&self) -> Self {
        Seen {
            at: self.at,
            pass: self.pass,
            what: self.what.clone(),
        }
    }
}

/// What `read` found for the view `id`, asked on every frame that shows it.
pub fn look<T: Any + Send + Sync>(
    ctx: &egui::Context,
    id: egui::Id,
    read: impl FnOnce() -> T,
) -> Arc<T> {
    let pass = ctx.cumulative_pass_nr();
    let kept = ctx
        .data(|d| d.get_temp::<Seen<T>>(id))
        .filter(|seen| seen.pass + 2 >= pass && seen.at.elapsed() < EVERY);
    let mut seen = kept.unwrap_or_else(|| Seen {
        at: Instant::now(),
        pass,
        what: Arc::new(read()),
    });
    seen.pass = pass;
    let what = seen.what.clone();
    ctx.data_mut(|d| d.insert_temp(id, seen));
    what
}

/// Read again at the next look: WebProbe changed the files itself.
pub fn forget<T: Any + Send + Sync>(ctx: &egui::Context, id: egui::Id) {
    ctx.data_mut(|d| d.remove::<Seen<T>>(id));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn files_are_read_when_the_view_comes_up_and_after_a_change() {
        let ctx = egui::Context::default();
        let id = egui::Id::unique("disk-view-test");
        let mut reads = 0u32;
        let mut frame = |forget_first: bool, shown: bool| {
            let out = ctx.run_ui(Default::default(), |ui| {
                if forget_first {
                    forget::<u32>(ui.ctx(), id);
                }
                if shown {
                    look(ui.ctx(), id, || {
                        reads += 1;
                        reads
                    });
                }
            });
            out.drop_without_applying_deltas();
            reads
        };
        assert_eq!(frame(false, true), 1);
        assert_eq!(frame(false, true), 1, "the view stays");
        assert_eq!(frame(true, true), 2, "a change of our own");
        for _ in 0..4 {
            frame(false, false);
        }
        assert_eq!(frame(false, true), 3, "it comes up again");
    }
}

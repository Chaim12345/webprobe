//! Exports never replace a file without being asked twice. Most export
//! paths are typed into a field, so a slip of the name used to overwrite
//! whatever was there in silence; Burp's save dialogs ask before they
//! replace a file. The first click on a path that already exists only
//! warns; a second click on the same path, for the same export, replaces
//! the file.

use eframe::egui;

/// May the export `key` write to `path` now? True when nothing is there,
/// or when this is the second click for the same path. Otherwise the user
/// is told the file exists and the export is armed for that path.
pub fn may_write(ctx: &egui::Context, key: &str, path: &str) -> bool {
    let id = egui::Id::unique(("export-guard", key));
    let armed: Option<String> = ctx.data(|d| d.get_temp(id));
    let (allowed, arm) = decide(armed.as_deref(), path, std::path::Path::new(path).exists());
    ctx.data_mut(|d| match &arm {
        Some(p) => {
            d.insert_temp(id, p.clone());
        }
        None => d.remove::<String>(id),
    });
    if !allowed {
        crate::feedback::toast(
            crate::feedback::Level::Warn,
            format!("{path} already exists: click again to replace it"),
        );
    }
    allowed
}

/// The decision without the UI: whether to write, and the path left armed.
fn decide(armed: Option<&str>, path: &str, exists: bool) -> (bool, Option<String>) {
    if !exists || armed == Some(path) {
        (true, None)
    } else {
        (false, Some(path.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::decide;

    #[test]
    fn a_new_file_is_written_at_once() {
        assert_eq!(decide(None, "/tmp/a.csv", false), (true, None));
    }

    #[test]
    fn an_existing_file_needs_a_second_click_on_the_same_path() {
        let (first, armed) = decide(None, "/tmp/a.csv", true);
        assert!(!first);
        assert_eq!(armed.as_deref(), Some("/tmp/a.csv"));
        assert_eq!(decide(armed.as_deref(), "/tmp/a.csv", true), (true, None));
        // A different path is asked about afresh.
        let (other, rearmed) = decide(armed.as_deref(), "/tmp/b.csv", true);
        assert!(!other);
        assert_eq!(rearmed.as_deref(), Some("/tmp/b.csv"));
    }

    #[test]
    fn the_guard_through_an_egui_context() {
        let dir = std::env::temp_dir().join(format!("wp-export-guard-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("out.csv");
        let path = file.to_string_lossy().to_string();
        let ctx = eframe::egui::Context::default();
        assert!(super::may_write(&ctx, "t", &path), "nothing there yet");
        std::fs::write(&file, "old").unwrap();
        assert!(!super::may_write(&ctx, "t", &path), "first click warns");
        assert!(super::may_write(&ctx, "t", &path), "second click replaces");
        assert!(!super::may_write(&ctx, "t", &path), "and then asks again");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

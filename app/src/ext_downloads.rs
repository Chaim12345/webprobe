//! Extensions > APIs: what someone needs to write a Java extension, saved
//! where they choose (UG-19). The Montoya interfaces and their documentation
//! come from Maven Central, pinned; the starter project is WebProbe's own.

use eframe::egui::Ui;
use webprobe_core::maven::{Artifact, MONTOYA_API, MONTOYA_JAVADOC, MONTOYA_SOURCES};

use crate::feedback::{Level, toast};

/// The three downloads, as buttons.
pub(crate) fn buttons(ui: &mut Ui) {
    ui.horizontal(|ui| {
        for (label, hint, artifact) in [
            (
                "Download interface files",
                "The Java source of the Montoya interfaces",
                &MONTOYA_SOURCES,
            ),
            (
                "Download Javadoc files",
                "The documentation of the Montoya interfaces, to read offline",
                &MONTOYA_JAVADOC,
            ),
        ] {
            let hint = format!("{hint}, version {}, from Maven Central", artifact.version);
            if ui.button(label).on_hover_text(hint).clicked() {
                download(artifact);
            }
        }
        let starter = ui.button("Download starter project");
        if (starter.on_hover_text("A small Java extension with its build file")).clicked() {
            crate::save_as::ask(vec![("my-extension.zip".into(), zip(&starter_project()))]);
        }
    });
}

/// Fetch `artifact` on a thread of its own, then ask where to save it.
fn download(artifact: &'static Artifact) {
    webprobe_core::util::spawn_contained("extension-api-download", move || {
        let name = artifact.file_name();
        let read = artifact.ensure().map_err(|e| e.0);
        match read.and_then(|path| std::fs::read(path).map_err(|e| e.to_string())) {
            Ok(bytes) => crate::save_as::ask(vec![(name, bytes)]),
            Err(why) => toast(Level::Error, format!("{name}: {why}")),
        }
    });
}

/// The files of the starter project, by their path in it.
fn starter_project() -> Vec<(&'static str, String)> {
    let build = include_str!("ext_downloads/build.gradle.kts");
    vec![
        (
            "my-extension/README.md",
            include_str!("ext_downloads/README.md").into(),
        ),
        (
            "my-extension/settings.gradle.kts",
            "rootProject.name = \"my-extension\"\n".into(),
        ),
        (
            "my-extension/build.gradle.kts",
            build.replace("@VERSION@", MONTOYA_API.version),
        ),
        (
            "my-extension/src/main/java/Extension.java",
            include_str!("ext_downloads/Extension.java").into(),
        ),
    ]
}

/// A zip archive of a few small text files, not compressed.
fn zip(files: &[(&str, String)]) -> Vec<u8> {
    // 1 January 1980, the first day a zip can name.
    const DAY: u16 = 0x21;
    const UTF8_NAMES: u16 = 1 << 11;
    let (mut out, mut directory) = (Vec::new(), Vec::new());
    let size = |n: usize| (n as u32).to_le_bytes();
    for (name, text) in files {
        let at = out.len();
        let mut crc = flate2::Crc::new();
        crc.update(text.as_bytes());
        // What the local header and the directory have in common.
        let mut common = Vec::new();
        for field in [20, UTF8_NAMES, 0, 0, DAY] {
            common.extend(field.to_le_bytes());
        }
        common.extend(crc.sum().to_le_bytes());
        common.extend(size(text.len()));
        common.extend(size(text.len()));
        common.extend((name.len() as u16).to_le_bytes());
        common.extend([0; 2]);
        out.extend(b"PK\x03\x04");
        out.extend(&common);
        out.extend(name.as_bytes());
        out.extend(text.as_bytes());
        directory.extend(b"PK\x01\x02\x14\x00");
        directory.extend(&common);
        directory.extend([0; 10]);
        directory.extend(size(at));
        directory.extend(name.as_bytes());
    }
    let at = out.len();
    out.extend(&directory);
    out.extend(b"PK\x05\x06\0\0\0\0");
    let count = (files.len() as u16).to_le_bytes();
    out.extend([count, count].concat());
    out.extend(size(directory.len()));
    out.extend(size(at));
    out.extend([0; 2]);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The archive opens in the reader a JDK has: `jar`, and Python's here.
    #[test]
    fn the_starter_project_is_an_archive_others_can_read() {
        let files = starter_project();
        assert!(files[2].1.contains(&format!(
            "montoya-api:{}\"",
            webprobe_core::maven::MONTOYA_API.version
        )));
        let path = std::env::temp_dir().join(format!("wp-starter-{}.zip", std::process::id()));
        std::fs::write(&path, zip(&files)).unwrap();
        let script = "import sys,zipfile\nz=zipfile.ZipFile(sys.argv[1])\nassert z.testzip() is None\nfor n in z.namelist(): print(n, len(z.read(n)))";
        let run = std::process::Command::new("python3")
            .args(["-I", "-c", script])
            .arg(&path)
            .output();
        let _ = std::fs::remove_file(&path);
        let Ok(run) = run else {
            return; // No Python on this machine.
        };
        let listed = String::from_utf8_lossy(&run.stdout).replace('\r', "");
        let want: String = (files.iter())
            .map(|(name, text)| format!("{name} {}\n", text.len()))
            .collect();
        assert_eq!(listed, want, "{}", String::from_utf8_lossy(&run.stderr));
    }
}

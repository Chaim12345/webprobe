//! The original files of source maps as one zip file, for the desktop's
//! "Save original source files".

use crate::bapp_bundle::ZipWriter;
use crate::source_map::Originals;

/// The files in a zip, in their folders.
pub fn zip(files: &Originals) -> Result<Vec<u8>, String> {
    let large = |_| "the files are too many or too large for one zip file".to_string();
    let mut out = ZipWriter::default();
    for (path, text) in files.files() {
        out.add(path, text.as_bytes()).map_err(large)?;
    }
    out.finish().map_err(large)
}

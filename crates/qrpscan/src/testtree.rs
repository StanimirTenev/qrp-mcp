//! A tree of small files written out, scanned at the full level and removed: the fixtures of
//! batch 0.62.0's rows 885, 787, 816 and 1019.

use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::Value;

static NEXT: AtomicUsize = AtomicUsize::new(0);

pub fn document(files: &Value) -> Value {
    document_with(files, false)
}

/// The same with the `symmetric` section, where asked.
pub fn document_with(files: &Value, symmetric: bool) -> Value {
    let dir = std::env::temp_dir().join(format!("qrpscan-tree-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    for (file, text) in files.as_object().unwrap() {
        let path = dir.join(file);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text.as_str().unwrap()).unwrap();
    }
    let mut r = crate::scan::scan_repo(&dir);
    let mut doc = crate::coverage::document_with(&dir.to_string_lossy(), &mut r, 0.0, symmetric);
    crate::tail::at_level(&mut doc, "full");
    let _ = std::fs::remove_dir_all(&dir);
    doc
}

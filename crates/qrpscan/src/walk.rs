//! The walk of `qrpcore` with this scanner's folders and manifests.

pub use qrpcore::walk::*;

use crate::claim::{FileName, claim};
use std::path::Path;

pub fn walk(root: &Path) -> Walk {
    let c = claim();
    let is_manifest = |name: &str| c.is_manifest(&FileName { name, parent_name: "", ancestors: &[] });
    qrpcore::walk::walk(root, &Scope { excluded_dirs: &c.excluded_dirs, is_manifest: &is_manifest })
}

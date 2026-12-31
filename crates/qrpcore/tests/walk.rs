//! Every file is accounted for: read, left out by name, or named as a problem.

use qrpcore::walk::{Problem, Scope, walk};
use std::collections::HashSet;
use std::fs;

#[test]
fn every_file_is_read_counted_or_named() {
    let root = std::env::temp_dir().join(format!("qrpcore-walk-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    for (path, text) in [("b/a.txt", "1"), ("a.txt", "2"), ("skip/x.txt", "3"), ("skip/deep/y.txt", "4"), ("b/vendor/v.txt", "5"), ("c/m.lock", "6"), ("c/vendor/w.txt", "7")] {
        let path = root.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }
    #[cfg(unix)]
    std::os::unix::fs::symlink("a.txt", root.join("link.txt")).unwrap();
    let excluded: HashSet<String> = ["skip", "vendor"].map(String::from).into();
    let got = walk(&root, &Scope { excluded_dirs: &excluded, is_manifest: &|n| n == "m.lock" });
    // `vendor` without a manifest beside it is the project's own folder; with one, a copy of others' code.
    assert_eq!(got.files.iter().map(|f| f.rel.as_str()).collect::<Vec<_>>(), ["a.txt", "b/a.txt", "b/vendor/v.txt", "c/m.lock"]);
    assert_eq!(got.excluded_counts, [("vendor".to_string(), 1), ("skip".to_string(), 2)]);
    #[cfg(unix)]
    assert_eq!(got.problems, [Problem::Symlink("link.txt".into())]);
    #[cfg(not(unix))]
    assert_eq!(got.problems, Vec::<Problem>::new());
    fs::remove_dir_all(&root).unwrap();
}

#[test]
fn a_root_that_is_not_there_is_a_problem_and_not_an_empty_tree() {
    let got = walk(std::path::Path::new("/no/such/folder"), &Scope { excluded_dirs: &HashSet::new(), is_manifest: &|_| false });
    assert_eq!((got.files.len(), got.problems), (0, vec![Problem::Dir(".".into())]));
}

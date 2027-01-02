//! What a pass does to each file, so that a file that stops it costs that file and not the scan. The pass goes on with
//! the others, then `Failed` names the files it stopped at, and `coverage::document_with` scans again without them:
//! they stand under `claimed_but_not_decoded`, as a file does whose reading stopped (scan.rs, `read_one`).
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Mutex;

/// The files a pass stopped at.
pub(crate) struct Failed(pub Vec<String>);

/// `text::par_map`, and `Failed` at its end where `f` stopped at a file.
pub(crate) fn par_map<T: Send, F: Fn(&String) -> T + Sync>(items: &[String], f: F) -> Vec<T> {
    let failed: Mutex<Vec<(bool, String)>> = Mutex::new(vec![]);
    let done = crate::text::par_map(items, |path| {
        #[cfg(test)]
        let f = |p: &String| if p.ends_with("stops_a_pass.py") { panic!("a test") } else { f(p) };
        catch_unwind(AssertUnwindSafe(|| f(path)))
            .map_err(|why| {
                // a lock that another file's stop left behind is no fault of this one
                let after_another = why.downcast_ref::<String>().is_some_and(|m| m.contains("PoisonError"));
                failed.lock().unwrap().push((after_another, path.clone()));
            })
            .ok()
    });
    let failed = failed.into_inner().unwrap();
    if !failed.is_empty() {
        let own: Vec<String> = failed.iter().filter(|(after, _)| !after).map(|(_, p)| p.clone()).collect();
        std::panic::resume_unwind(Box::new(Failed(if own.is_empty() { failed.into_iter().map(|(_, p)| p).collect() } else { own })));
    }
    done.into_iter().flatten().collect()
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_file_that_stops_a_pass_is_named_and_the_others_are_read() {
        let dir = std::env::temp_dir().join(format!("qrpscan_each_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let text = "from cryptography.hazmat.primitives.asymmetric import rsa\nk = rsa.generate_private_key(65537, 2048)\n";
        for name in ["a.py", "stops_a_pass.py", "z.py"] {
            std::fs::write(dir.join(name), text).unwrap();
        }
        let mut r = crate::scan::scan_repo(&dir);
        let doc = crate::coverage::document_with(&dir.to_string_lossy(), &mut r, 0.0, true);
        for name in ["a.py", "stops_a_pass.py", "z.py"] {
            std::fs::remove_file(dir.join(name)).unwrap();
        }
        std::fs::remove_dir(&dir).unwrap();
        let used: Vec<&str> = doc["evidence"]["source_code"].as_array().unwrap().iter().filter(|x| x["use"] == "use").map(|x| x["path"].as_str().unwrap()).collect();
        assert_eq!(used, ["a.py", "z.py"]);
        assert!(serde_json::to_string(&doc["coverage"]).unwrap().contains("stops_a_pass.py"));
        assert!(!doc["verdict"].as_str().unwrap().contains("read every one"), "{}", doc["verdict"]);
    }
}

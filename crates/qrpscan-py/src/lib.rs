//! `import qrpscan; qrpscan.scan_repo(path) -> dict`: qrp-mcp 0.61.0's scan result for a
//! directory (what `qrp_mcp.scan.scan_directory(path)` returns, before any level masks
//! the lines), computed by qrpscan. The scan runs with the GIL released.
//!
//! `coverage.instrument` names qrpscan; qrp-mcp's adapter replaces it with its own block.
use pyo3::exceptions::{PyNotADirectoryError, PyOSError};
use pyo3::prelude::*;
use pyo3::types::{PyDict, PyList};
use serde_json::Value;
use std::path::PathBuf;

fn to_py<'py>(py: Python<'py>, v: &Value) -> PyResult<Bound<'py, PyAny>> {
    Ok(match v {
        Value::Null => py.None().into_bound(py),
        Value::Bool(b) => b.into_pyobject(py)?.to_owned().into_any(),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                i.into_pyobject(py)?.into_any()
            } else if let Some(u) = n.as_u64() {
                u.into_pyobject(py)?.into_any()
            } else {
                n.as_f64().unwrap_or(f64::NAN).into_pyobject(py)?.into_any()
            }
        }
        Value::String(s) => s.into_pyobject(py)?.into_any(),
        Value::Array(a) => {
            let l = PyList::empty(py);
            for x in a {
                l.append(to_py(py, x)?)?;
            }
            l.into_any()
        }
        Value::Object(m) => {
            let d = PyDict::new(py);
            for (k, x) in m {
                d.set_item(k, to_py(py, x)?)?;
            }
            d.into_any()
        }
    })
}

/// scan_repo(path) -> dict: the scan result of the directory at `path`, as qrp-mcp 0.61.0's
/// scan_directory(path) gives it (no profile but nist, no config file, no baseline).
/// With the `symmetric` section (hashes, ciphers, MACs, key derivation); `symmetric=False` leaves it out.
#[pyfunction]
#[pyo3(signature = (path, symmetric=true))]
fn scan_repo<'py>(py: Python<'py>, path: PathBuf, symmetric: bool) -> PyResult<Bound<'py, PyAny>> {
    let root = std::fs::canonicalize(&path).map_err(|e| PyOSError::new_err(format!("{}: {e}", path.display())))?;
    let root = PathBuf::from(root.to_string_lossy().trim_start_matches("\u{5c}\u{5c}?\u{5c}").to_string());
    if !root.is_dir() {
        return Err(PyNotADirectoryError::new_err(format!("not a directory: {}", root.display())));
    }
    let doc = py.detach(|| {
        let clock = std::time::Instant::now();
        let mut result = qrpscan_core::scan::scan_repo(&root);
        let seconds = clock.elapsed().as_secs_f64();
        qrpscan_core::coverage::document_with(&root.to_string_lossy(), &mut result, seconds, symmetric)
    });
    to_py(py, &doc)
}

#[pymodule]
fn qrpscan(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(scan_repo, m)?)?;
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    m.add("SYMMETRIC", true)?;
    m.add("PORT_OF", qrpscan_core::PORT_OF)?;
    Ok(())
}

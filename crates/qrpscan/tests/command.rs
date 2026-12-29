//! Row 1055: the command refuses what it does not take, instead of ignoring it with exit 0.
use std::process::Command;

fn code(args: &[&str]) -> i32 {
    let tree = std::env::temp_dir().join("qrpscan-row-1055");
    std::fs::create_dir_all(&tree).unwrap();
    std::fs::write(tree.join("a.py"), "x = 1\n").unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_qrpscan")).arg("scan").arg(&tree).args(args).output().unwrap();
    out.status.code().unwrap()
}

#[test]
fn a_gate_it_does_not_have_is_not_a_pass() {
    for args in [
        &["--mandate", "cnsa-2.0", "--min-coverage", "100"][..],
        &["--format", "sarif"],
        &["--level=full"],
        &["another-tree"],
        &["--out"],
    ] {
        assert_eq!(code(args), 2, "{args:?}");
    }
}

#[test]
fn what_it_takes_still_runs() {
    for args in [&[][..], &["--no-config"], &["--level", "full"], &["--symmetric"]] {
        assert_eq!(code(args), 0, "{args:?}");
    }
}

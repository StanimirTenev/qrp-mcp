//! qrpscan: qrp-mcp's quantum-readiness scanner, ported to Rust conformance-first.
//!
//! Reference: qrp-mcp (Apache-2.0), the version in `PORT_OF`. The rule tables were exported
//! from qrp-mcp by the scripts in `tools/` (the version each was exported from is its
//! `qrp_mcp_version` field, where it has one) and the rows of later versions ported by hand;
//! the logic around them is ported by hand, function by function.

/// The one place for the qrp-mcp version this port follows (ZA-OPRAVYANE row 10, §5): the
/// coverage block's `port_of`, the Python module's `PORT_OF` and the tools built on this crate read it here.
/// It is this crate's own version, which a release sets with the rest (tests/test_versions_agree.py):
/// written by hand it stayed at 0.62.0 in the 0.63.0-rc1 wheel, and qrp-mcp then never used the core.
pub const PORT_OF: &str = match std::str::from_utf8(&PORT_OF_BYTES) {
    Ok(s) => s,
    Err(_) => panic!("a version is ASCII"),
};
const PACKAGE: &str = concat!("qrp-mcp ", env!("CARGO_PKG_VERSION"));
const PORT_OF_BYTES: [u8; port_of_len(PACKAGE)] = port_of_bytes(PACKAGE);

/// `0.63.0-rc.1` is written `0.63.0rc1` in Python (PEP 440): after a hyphen, neither it nor a dot.
const fn port_of_len(s: &str) -> usize {
    let (b, mut i, mut n, mut pre) = (s.as_bytes(), 0, 0, false);
    while i < b.len() {
        pre = pre || (b[i] == b'-' && i > 7);
        if !(pre && (b[i] == b'-' || b[i] == b'.')) {
            n += 1;
        }
        i += 1;
    }
    n
}

const fn port_of_bytes<const N: usize>(s: &str) -> [u8; N] {
    let (b, mut i, mut n, mut pre, mut out) = (s.as_bytes(), 0, 0, false, [0u8; N]);
    while i < b.len() {
        pre = pre || (b[i] == b'-' && i > 7);
        if !(pre && (b[i] == b'-' || b[i] == b'.')) {
            out[n] = b[i];
            n += 1;
        }
        i += 1;
    }
    out
}

#[cfg(test)]
mod port_of {
    #[test]
    fn it_is_the_version_of_this_crate_as_python_writes_it() {
        assert_eq!(super::PORT_OF.replace(' ', ""), format!("qrp-mcp{}", env!("CARGO_PKG_VERSION").replacen("-rc.", "rc", 1).replacen("-rc", "rc", 1)));
        const RC: &str = "qrp-mcp 0.63.0-rc.1";
        assert_eq!(&super::port_of_bytes::<{ super::port_of_len(RC) }>(RC), b"qrp-mcp 0.63.0rc1");
        assert_eq!(&super::port_of_bytes::<{ super::port_of_len("qrp-mcp 1.2.3") }>("qrp-mcp 1.2.3"), b"qrp-mcp 1.2.3");
    }
}

pub mod adaptive;
pub mod assets;
pub mod aws_tls;
pub mod ban;
pub mod cbom;
pub mod cfgreaders;
pub mod certificates;
pub mod ci;
pub mod claim;
pub mod classifier;
pub mod deps;
pub use qrpcore::der;
pub mod ec;
pub mod energy;
pub mod framework_keys;
pub mod openpgp;
pub mod oids;
pub mod opcua;
pub mod outside;
pub mod pki;
pub mod plist;
pub mod snk;
pub mod preproc;
pub mod bodies;
mod narrowed;
mod proven;
mod lowered;
mod kept;
pub mod notuse;
pub mod handed;
pub mod inherited;
mod offers;
mod agreed;
mod headline;
mod plain;
pub mod unrun;
pub mod unseen;
pub mod post;
pub mod components;
pub mod configpass;
pub mod configrows;
pub mod coverage;
pub mod declared;
pub mod detect;
pub mod implied;
pub mod indirection;
pub mod jcachoice;
pub mod jose;
pub mod tlsclients;
pub mod tlsnames;
pub mod tlsplaces;
pub mod tlsservers;
mod tests2c;
mod tests0591;
mod tests060;
mod parity060;
mod parity060r3;
mod parity060r4;
mod parity061;
mod tests0611;
mod tests062;
mod tests062b;
mod tests062c;
mod tests063a;
mod tests063b;
mod tests_symuse;
mod tests063_1031;
#[cfg(test)]
mod tests063v;
#[cfg(test)]
mod tests063z;
#[cfg(test)]
mod tests063t;
mod tests063b_1031;
mod tests063c_1031;
mod tests063d_1031;
mod tests063y;
mod tests063b_1056;
pub mod calltext;
pub mod jskeys;
pub mod protover;
#[cfg(test)]
mod tests063k;
pub use qrpcore::nesting;
pub mod keycalls;
pub mod keyuse;
pub mod noise;
pub mod unnamed;
pub mod keygen;
pub mod filecalls;
pub mod k8ssecret;
pub mod libcalls;
mod literals;
mod libpaths;
pub mod libsupport;
pub mod listeners;
pub mod names;
pub mod namedkeys;
mod each;
pub mod keybody;
pub mod pyast;
pub use qrpcore::pyre;
pub mod randomness;
pub mod reached;
pub mod registry;
pub mod remediation;
pub mod rows060;
pub mod rows063b;
pub mod passes060;
pub mod rules;
pub mod rusttests;
pub mod samples;
pub mod rubypkey;
pub mod scan;
pub mod secsettings;
pub mod oldtls;
pub mod keydetails;
pub mod serverxml;
#[cfg(test)]
mod tests063g;
#[cfg(test)]
mod tests063r;
#[cfg(test)]
mod tests063r2;
#[cfg(test)]
mod tests063r3;
#[cfg(test)]
mod tests063w;
mod tests_w9;
mod tests_w14;
mod tests_w16;
mod tests_w17;
#[cfg(test)]
mod tests_w18;
mod tests_w20;
#[cfg(test)]
mod tests_w22;
#[cfg(test)]
mod tests_w23;
#[cfg(test)]
mod tests_w25;
#[cfg(test)]
mod tests_w26;
mod tests_w28;
mod tests_w29;
mod tests_w30;
mod tests_w31;
mod tests_w32;
mod tests_w33;
mod tests_tls_lists;
mod tests_0640;
#[cfg(test)]
mod tests063f;
#[cfg(test)]
mod tests1024;
#[cfg(test)]
mod tests_speed;
#[cfg(test)]
mod tests_w6;
pub mod signkeys;
pub mod pkcs12;
pub mod sigcheck;
pub mod sizes;
pub mod srcpasses;
pub mod statements;
pub mod step6;
pub mod subject;
pub mod suites;
pub mod standards;
pub mod symuse;
pub mod tail;
#[cfg(test)]
mod testtree;
pub use qrpcore::text;
pub mod tlspolicy;
pub mod walk;
pub mod versionrole;
#[cfg(test)]
mod tests063e_1074;
#[cfg(test)]
mod tests063e_long_line;

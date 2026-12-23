//! .NET strong-name key files (`.snk`, ZA-OPRAVYANE row 311; qrp-mcp snk.py): a CryptoAPI
//! RSA key BLOB, decoded only when its length is exactly that layout's.

use crate::certificates::Row;
use serde_json::json;

/// `snk.decode`: (private, bits) of a plain RSA key BLOB.
pub fn decode(raw: &[u8]) -> Option<(bool, u64)> {
    if raw.len() < 20 || !(raw[0] == 0x06 || raw[0] == 0x07) {
        return None;
    }
    let magic = &raw[8..12];
    let bits = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]) as u64;
    if bits == 0 || bits % 16 != 0 {
        return None;
    }
    let len = raw.len() as u64;
    if raw[0] == 0x07 && magic == b"RSA2" && len == 20 + 9 * bits / 16 {
        return Some((true, bits));
    }
    if raw[0] == 0x06 && magic == b"RSA1" && len == 20 + bits / 8 {
        return Some((false, bits));
    }
    None
}

/// `snk.scan`: (algorithm rows, private key rows); both empty when it does not decode.
pub fn scan(rel_path: &str, raw: &[u8]) -> (Vec<Row>, Vec<Row>) {
    let Some((private, bits)) = decode(raw) else { return (vec![], vec![]) };
    let kind = if private { "private and public key" } else { "public key" };
    let blob = if private { "RSA2" } else { "RSA1" };
    let row = json!({"path": rel_path, "line": 1, "algorithm": "RSA", "key_size": bits,
        "description": format!("RSA {bits}-bit strong-name {kind} (.snk, CryptoAPI {blob} key BLOB): the key a .NET assembly's strong-name signature is made with"),
        "excerpt": format!(".snk {blob} BLOB, bitlen {bits}"),
        "evidence_kind": "declaration"});
    let keys = if private {
        vec![json!({"path": rel_path, "line": 1, "type": "strong-name key pair (.snk)",
            "description": "private key material in a .NET strong-name key pair",
            "key_algorithm": "RSA", "key_size": bits})]
    } else {
        vec![]
    };
    let m = |v: serde_json::Value| v.as_object().unwrap().clone();
    (vec![m(row)], keys.into_iter().map(m).collect())
}

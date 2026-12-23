//! qrp-mcp 0.60.0 `opcua.py`: OPC UA SecurityPolicies -- what each one rests on (the OPC
//! Foundation profile database), and where a configuration or code names one.

use crate::pyre;
use fancy_regex::Regex;
use std::sync::OnceLock;

const DEPRECATED: &str = "deprecated";
const NOT_MARKED: &str = "not marked deprecated";
const NON_STANDARD: &str = "not in the OPC Foundation profile database";

/// (families, status, what) of a policy the database holds.
fn policy(name: &str) -> Option<(Vec<&'static str>, &'static str, String)> {
    let fixed: Option<(&[&str], &str, &str)> = match name {
        "None" => Some((&[], NOT_MARKED, "no asymmetric or symmetric algorithm (AsymmetricSignatureAlgorithm_None)")),
        "Basic128Rsa15" => Some((&["RSA", "SHA1"], DEPRECATED, "RSA-PKCS15-SHA1 signatures, RSA-PKCS15 encryption, RSA 1024-2048; deprecated since 1.04 for SHA-1")),
        "Basic256" => Some((&["RSA", "SHA1"], DEPRECATED, "RSA-PKCS15-SHA1 signatures, RSA-OAEP-SHA1 encryption, RSA 1024-2048; deprecated since 1.04 for SHA-1")),
        "Basic256Sha256" => Some((&["RSA"], NOT_MARKED, "RSA-PKCS15-SHA2-256 signatures, RSA-OAEP-SHA1 encryption, RSA 2048-4096")),
        "Aes128_Sha256_RsaOaep" => Some((&["RSA"], NOT_MARKED, "RSA-PKCS15-SHA2-256 signatures, RSA-OAEP-SHA1 encryption, RSA 2048-4096")),
        "Aes256_Sha256_RsaPss" => Some((&["RSA"], NOT_MARKED, "RSA-PSS-SHA2-256 signatures, RSA-OAEP-SHA2-256 encryption, RSA 2048-4096")),
        "RSA_DH_AesGcm" | "RSA_DH_ChaChaPoly" => Some((&["RSA", "DH"], NOT_MARKED, "RSA-PKCS15-SHA2-256 signatures, finite-field DH (ffdhe2048-4096)")),
        "PubSub-Aes128-CTR" => Some((&[], NOT_MARKED, "symmetric only (AES128-CTR, HMAC-SHA2-256)")),
        "PubSub-Aes256-CTR" => Some((&[], NOT_MARKED, "symmetric only (AES256-CTR, HMAC-SHA2-256)")),
        "ECC_curve25519_ChaCha20Poly1305" => Some((&["Ed25519", "X25519"], DEPRECATED, "Ed25519 signatures, X25519 (interim name)")),
        "ECC_curve448_ChaCha20Poly1305" => Some((&["Ed448", "X448"], DEPRECATED, "Ed448 signatures, X448 (interim name)")),
        _ => None,
    };
    if let Some((f, s, w)) = fixed {
        return Some((f.to_vec(), s, w.to_string()));
    }
    const CURVES: &[(&str, &[&str], &str)] = &[
        ("nistP256", &["ECDSA", "ECDH"], "ECDSA-SHA2-256 signatures, ECDH P-256"),
        ("nistP384", &["ECDSA", "ECDH"], "ECDSA-SHA2-384 signatures, ECDH P-384"),
        ("brainpoolP256r1", &["ECDSA", "ECDH"], "ECDSA-SHA2-256 signatures, ECDH brainpoolP256r1"),
        ("brainpoolP384r1", &["ECDSA", "ECDH"], "ECDSA-SHA2-384 signatures, ECDH brainpoolP384r1"),
        ("curve25519", &["Ed25519", "X25519"], "Ed25519 signatures, X25519"),
        ("curve448", &["Ed448", "X448"], "Ed448 signatures, X448"),
    ];
    let rest = name.strip_prefix("ECC_")?;
    for (curve, families, what) in CURVES {
        if rest == *curve {
            return Some((families.to_vec(), DEPRECATED, format!("{what}; replaced by the _AesGcm and _ChaChaPoly facets")));
        }
        if rest == format!("{curve}_AesGcm") || rest == format!("{curve}_ChaChaPoly") {
            return Some((families.to_vec(), NOT_MARKED, what.to_string()));
        }
    }
    None
}

fn canonical(written: &str) -> String {
    let squashed = match written {
        "Aes128Sha256RsaOaep" => "Aes128_Sha256_RsaOaep",
        "Aes256Sha256RsaPss" => "Aes256_Sha256_RsaPss",
        "EccNistP256AesGcm" => "ECC_nistP256_AesGcm",
        "EccNistP256ChaChaPoly" => "ECC_nistP256_ChaChaPoly",
        "EccNistP256" => "ECC_nistP256",
        "EccNistP384" => "ECC_nistP384",
        "EccBrainpoolP256r1" => "ECC_brainpoolP256r1",
        "EccBrainpoolP384r1" => "ECC_brainpoolP384r1",
        "EccCurve25519" => "ECC_curve25519",
        "EccCurve448" => "ECC_curve448",
        "Aes128CtrTPM" | "Aes128Ctr" => "PubSub-Aes128-CTR",
        "Aes256CtrTPM" | "Aes256Ctr" => "PubSub-Aes256-CTR",
        "NoSecurity" => "None",
        w => w,
    };
    match squashed {
        "EccNistP256" => "ECC_nistP256",
        "PubSub_Aes128_CTR" => "PubSub-Aes128-CTR",
        "PubSub_Aes256_CTR" => "PubSub-Aes256-CTR",
        w => w,
    }
    .to_string()
}

fn patterns() -> &'static Vec<Regex> {
    static P: OnceLock<Vec<Regex>> = OnceLock::new();
    P.get_or_init(|| {
        let rsa5 = r"Basic128Rsa15|Basic256Sha256|Basic256";
        let end = r"(?![A-Za-z0-9_])";
        let frag = r"None|Basic128Rsa15|Basic256Sha256|Basic256Rsa15|Basic256|Aes128_Sha256_RsaOaep|Aes256_Sha256_RsaPss|RSA_DH_(?:AesGcm|ChaChaPoly)|ECC_(?:nistP256|nistP384|brainpoolP256r1|brainpoolP384r1|curve25519|curve448)(?:_AesGcm|_ChaChaPoly|_ChaCha20Poly1305)?|PubSub[-_]Aes(?:128|256)[-_]CTR|EccNistP256|Https|Basic128|Basic192Rsa15|Basic192";
        [
            format!(r"opcfoundation\.org/UA/SecurityPolicy#(?P<p>{frag}){end}"),
            format!(r"\bSecurityPolicies\.(?P<p>None|{rsa5}|Aes128_Sha256_RsaOaep|Aes256_Sha256_RsaPss|RSA_DH_(?:AesGcm|ChaChaPoly)|ECC_(?:nistP256|nistP384|brainpoolP256r1|brainpoolP384r1|curve25519|curve448)(?:_AesGcm|_ChaChaPoly|_ChaCha20Poly1305)?|Https){end}"),
            format!(r"\bUA_(?:SecurityPolicy_|ServerConfig_addSecurityPolicy_?|PubSubSecurityPolicy_)(?P<p>None|{rsa5}|Aes128Sha256RsaOaep|Aes256Sha256RsaPss|EccNistP256AesGcm|EccNistP256ChaChaPoly|EccNistP256|EccNistP384|EccBrainpoolP256r1|EccBrainpoolP384r1|EccCurve25519|EccCurve448|Aes128CtrTPM|Aes256CtrTPM|Aes128Ctr|Aes256Ctr)\s*\("),
            format!(r"\bSecurityPolicyType\.(?:(?P<p>NoSecurity)|(?P<q>{rsa5}|Aes128Sha256RsaOaep|Aes256Sha256RsaPss)_(?:Sign|SignAndEncrypt))\b"),
            format!(r"\bSecurityPolicy(?P<p>{rsa5}|Aes128Sha256RsaOaep|Aes256Sha256RsaPss)\b"),
            format!(r#"set_security_string\(\s*["'](?P<p>{rsa5}|Aes128Sha256RsaOaep|Aes256Sha256RsaPss),"#),
            format!(r"\bSecurityPolicy\.(?P<p>{rsa5}|Aes128_Sha256_RsaOaep|Aes256_Sha256_RsaPss|PubSub_Aes(?:128|256)_CTR|Basic128|Basic192Rsa15|Basic192|Basic256Rsa15){end}"),
            format!(r"\bSecurityPolicyURI(?P<p>None|{rsa5}|Aes128Sha256RsaOaep|Aes256Sha256RsaPss)\b"),
            format!(r#"\b(?:opcua\.SecurityPolicy|EnableSecurity)\(\s*"(?P<p>None|{rsa5}|Aes128Sha256RsaOaep|Aes256Sha256RsaPss)""#),
            r#""secpol"\s*:\s*"(?P<p>Basic128Rsa15|Basic256Sha256|Basic256Rsa15|Basic256|Basic192Rsa15|Basic192|Basic128|Aes128_Sha256_RsaOaep|Aes128_Sha256|PubSub_Aes(?:128|256)_CTR|None)""#.to_string(),
        ]
        .iter()
        .map(|p| pyre::compile(p, "").unwrap())
        .collect()
    })
}

/// `opcua.scan`: (policy as the database names it, byte position) for each policy on the line.
pub fn scan(line: &str) -> Vec<(String, usize)> {
    if !["ecurityPolic", "UA_", "secpol", "set_security_string", "EnableSecurity"].iter().any(|w| line.contains(w)) {
        return vec![];
    }
    let mut out: Vec<(String, usize)> = vec![];
    let mut seen: Vec<usize> = vec![];
    for pattern in patterns() {
        for c in pattern.captures_iter(line).filter_map(Result::ok) {
            let Some(m) = c.name("p").or_else(|| c.name("q")) else { continue };
            if seen.contains(&m.start()) {
                continue;
            }
            seen.push(m.start());
            out.push((canonical(m.as_str()), m.start()));
        }
    }
    out.sort_by_key(|x| x.1);
    out
}

/// `opcua.describe`: (families, status, sentence).
pub fn describe(name: &str) -> (Vec<&'static str>, &'static str, String) {
    match policy(name) {
        Some((families, status, what)) => {
            let note = if status == DEPRECATED && name.starts_with("ECC_") && name.matches('_').count() == 1 {
                " The OPC Foundation .NET stack does not mark it deprecated (IsDeprecated = false); the profile database does."
            } else {
                ""
            };
            let word = if status == DEPRECATED { "deprecated in the OPC Foundation profile database" } else { "not marked deprecated in the OPC Foundation profile database" };
            (families, status, format!("OPC UA SecurityPolicy {name}: {what}; {word}.{note}"))
        }
        None => (vec![], NON_STANDARD, format!("OPC UA SecurityPolicy {name}: {NON_STANDARD}; a stack's own name, and what it uses is not established here.")),
    }
}

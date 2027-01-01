//! `proven.py`: a row of a public-key algorithm says `use` only where the scanner saw the operation, and says which one
//! (W22). It only lowers: a row without proof reads `not_established` with the reason `no_operation_seen` and stays where it
//! was. A port function by function; what is asked of each reason, and why, is written there.

use crate::declared::{JS, LONGEST_LINE};
use crate::notuse::{CONTROL, FUNCTION_WORD, KEYED, NOT_TYPE, Places, calls_dotnet, cpp, flat, hits, label_code, space, split, verb, words_of, wordy};
use crate::offers::Where;
use serde_json::{Map, Value, json};
use std::collections::{HashMap, HashSet};
use std::path::Path;

/// The operation, and where the value or the name that holds it stands in its brackets.
type Taken = Option<(String, i64)>;
/// The line that hands a constant or a variable to an operation: its file, its number from 0, the name and the operation.
type Moved = (String, usize, String, String);

pub const REASON: &str = "no_operation_seen";
const REFUSED: &str = "expected_to_be_refused";
const BUILT: &str = "only_built";
const CATEGORIES: [&str; 5] = ["source_code", "iac", "ssh_kex", "tls_groups", "embedded_keys"];
const BLANK: [char; 4] = [' ', '\t', '\r', '\n'];
const BEFORE_A_SIGN: [char; 6] = [' ', '\t', ':', '+', '|', '?'];

const PUBLIC: &[&str] = &["RSA", "DSA", "ECDSA", "ECDH", "EC", "DH", "ED25519", "ED448", "EDDSA", "X25519", "X448", "ML-", "SLH-DSA", "FALCON",
    "FN-DSA", "SCHNORR", "ELGAMAL", "KYBER", "DILITHIUM", "NTRU", "HQC", "FRODOKEM", "XMSS", "LMS", "PUBLIC-KEY"];
const SEEN: &[&str] = &["body_operates", "creates", "function_of_a_table", "key_of_an_operation", "object_of_an_operation", "operation"];
const JSONISH: &[&str] = &[".json", ".json5", ".jsonc", ".properties", ".xml", ".yaml", ".yml"];
/// Words of a call that operates.
const OPERATES: &[&str] = &["agree", "connect", "csr", "decaps", "decapsulate", "decode", "decrypt", "decrypter", "decryptor", "derive", "dial",
    "encaps", "encapsulate", "encode", "encrypt", "encrypter", "encryptor", "exchange", "gen", "generate", "genkey", "handshake", "jwe", "jws",
    "jwt", "keygen", "keypair", "listen", "negotiate", "seal", "sign", "signature", "signatures", "signed", "signer", "signing", "token", "unwrap",
    "verification", "verifier", "verify", "wrap"];
/// What a call makes where it only assembles a value.
const ENCODES: &[&str] = &["base32", "base58", "base64", "buffer", "bytes", "decoder", "encoder", "hex", "json", "string", "text", "url", "utf8",
    "xml", "yaml"];
/// Words that begin or read something: an operation where the name also says of what.
const WEAKER: &[&str] = &["accept", "begin", "build", "check", "compute", "create", "final", "finalize", "from", "import", "init", "instance",
    "load", "make", "new", "open", "parse", "prepare", "read", "recover", "request", "setup", "shared", "start", "update", "validate"];
const OF_WHAT: &[&str] = &["account", "acme", "agent", "agree", "ca", "cert", "certificate", "certificates", "certs", "channel", "cipher", "client",
    "connection", "context", "crypto", "csr", "decaps", "decapsulate", "decrypt", "der", "derive", "encaps", "encapsulate", "encrypt", "exchange",
    "https", "jwe", "jwk", "jwks", "jws", "jwt", "key", "keypair", "keys", "pem", "pkcs12", "provider", "seal", "server", "session", "sign",
    "signature", "signer", "socket", "ssh", "ssl", "tls", "token", "transport", "unwrap", "verifier", "verify", "webcrypto", "wrap"];
const LOADS: &[&str] = &["decode", "from", "import", "load", "parse"];
const KEYS: &[&str] = &["certificate", "der", "jwk", "key", "keypair", "pem", "pkcs12", "pkcs8", "x509"];
const CONVERTS: &[&str] = &["as_bytes", "as_ref", "as_str", "clone", "copy", "encode", "getBytes", "into", "strip", "toString", "to_string",
    "to_vec", "trim", "unwrap"];
const OPTIONS: &[&str] = &["pubKeyCredParams"];
const REFUSES: &[&str] = &["banned", "blacklist", "blocklist", "denylist", "deprecated", "disallowed", "forbidden", "insecure", "refused",
    "rejected", "unsupported", "weak"];
const VALUES: &[&str] = &["attribute", "attributes", "column", "description", "descriptor", "document", "element", "entry", "field", "filter",
    "form", "header", "headers", "identifier", "message", "model", "object", "parameters", "params", "policy", "query", "record", "response",
    "rule", "schema", "spec", "statement", "template", "view"];
const MEMBERS: &[&str] = &["decrypt", "derive", "encrypt", "sign", "signing", "verify"];
const CHOSEN: &[&str] = &["alg", "algorithm", "algorithms", "cipher", "ciphers", "curve", "curves", "group", "groups", "kex", "padding", "sign",
    "signature", "signing", "suites"];
const STORES: &[&str] = &["add", "append", "dump", "dumps", "insert", "push", "put", "save", "serialize", "store", "write"];
const TOOLS: &[&str] = &["openssl", "openssl_bin", "ssh-keygen", "ssh-keyscan", "keytool", "gpg", "certtool", "cosign", "cfssl", "certbot",
    "minisign", "easyrsa", "step", "dnssec-keygen", "new-selfsignedcertificate"];
const SUBCOMMANDS: &[&str] = &["--ecc", "--full-generate-key", "--gen-key", "--generate-key", "--generate-privkey", "--key-type", "--quick-gen-key",
    "--quick-generate-key", "--rsa", "--rsa-key-size", "--sign", "--verify", "-a", "-certreq", "-g", "-genkey", "-genkeypair", "-genseckey", "-k",
    "-keyalg", "-keyalgorithm", "-newkey", "-selfcert", "-t", "-y", "build-ca", "ca", "certificate", "certonly", "cms", "crypto", "dgst", "dhparam",
    "dsa", "dsaparam", "ec", "ecparam", "gen-req", "gencert", "gendsa", "generate-key-pair", "genkey", "genpkey", "genrsa", "pkey", "pkeyutl",
    "renew", "req", "rsa", "rsautl", "s_client", "s_server", "sign", "sign-blob", "smime", "speed", "ts", "verify", "verify-blob", "x509"];
const DEFAULTED: &[&str] = &["generate-key-pair"];
const SAYS: &[&str] = &["abort", "die", "echo", "error", "fail", "info", "log", "printf", "skip", "warn"];
const KEY_FILES: &[&str] = &["", ".age", ".asc", ".bks", ".cer", ".cert", ".crl", ".crt", ".csr", ".der", ".gpg", ".jceks", ".jks", ".jwk", ".jwks",
    ".key", ".keystore", ".p12", ".p7b", ".p7c", ".p7s", ".p8", ".pem", ".pfx", ".pgp", ".pk8", ".ppk", ".pub", ".sig", ".snk", ".zone"];
/// Files that hold declarations and nothing else.
const STUBS: &[&str] = &[".d.ts", ".d.mts", ".d.cts", ".pyi"];
/// A test's words for "this call must raise".
const RAISES: &[&str] = &["XCTAssertThrowsError", "assertRaises", "assertRaisesRegex", "assertThrows", "assertThrowsExactly", "raises"];
const THROWS: &[&str] = &["Catch", "CatchAsync", "Throws", "ThrowsAny", "ThrowsAnyAsync", "ThrowsAsync", "ThrowsExactly", "ThrowsExactlyAsync",
    "ThrowsException", "ThrowsExceptionAsync"];
const VERIFIES: &[&str] = &["authenticate", "check", "decapsulate", "decode", "decrypt", "is", "open", "unwrap", "validate", "verification",
    "verified", "verifier", "verifies", "verify"];
/// Words of an error that is raised before anything is computed.
const OF_THE_KEY: &[&str] = &["alg", "algorithm", "algorithms", "argument", "arguments", "key", "keys", "parameter", "parameters", "supported",
    "type", "unsupported"];
const MAKES: &[&str] = &["create", "from", "gen", "generate", "import", "load", "new"];
const REGISTERS: &[&str] = &["criterion_group", "criterion_main"];
const SAMPLES: &[&str] = &["bench", "benches", "benchmark", "benchmarks", "demo", "demos", "doc", "docs", "example", "examples", "fixture",
    "fixtures", "mock", "mocks", "sample", "samples", "spec", "specs", "template", "templates", "test", "testdata", "testing", "tests"];
const CONFIGURES: &[&str] = &["application", "appsettings", "conf", "config", "configs", "configuration", "credential", "credentials", "env",
    "environment", "secret", "secrets", "settings"];
/// What a rule read in the grammar of one product.
const READ: &[&str] = &["AWS ELB TLS policy ", "OPC UA SecurityPolicy ", "Hyperledger Fabric BCCSP ", "FortiOS ", "named by an age recipient",
    "WireGuard ["];
/// What a document must hold to be of a kind whose reader is known.
const KINDS: &[(&str, &[&str])] = &[
    ("Kubernetes", &["apiVersion", "kind"]),
    ("CloudFormation", &["AWSTemplateFormatVersion"]),
    ("CloudFormation", &["Resources", "Type", "Properties"]),
    ("AWS Private CA", &["KeyAlgorithm", "SigningAlgorithm", "Subject"]),
    ("Azure Resource Manager", &["$schema", "contentVersion", "resources"]),
    ("Keycloak realm", &["realm", "providerId", "subType"]),
    ("Pebble", &["pebble", "listenAddress"]),
    ("Boulder key ceremony", &["ceremony-type", "key"]),
    ("Envoy", &["static_resources", "listeners"]),
    ("Envoy", &["tls_params"]),
    ("Traefik", &["tls", "options"]),
    ("cfssl request", &["CN", "key", "algo"]),
    ("cfssl", &["signing", "profiles"]),
    ("Docker Compose", &["services", "image"]),
    ("GitHub workflow", &["on", "jobs"]),
    ("Caddy", &["apps", "tls"]),
    ("step-ca", &["authority", "provisioners"]),
    ("Fabric", &["BCCSP", "Default"]),
    ("Fabric CA", &["csr", "keyrequest"]),
    ("python3-saml and php-saml", &["security", "signatureAlgorithm"]),
    ("Authelia", &["identity_providers", "oidc", "jwks"]),
];
/// A key that says the algorithm by itself, in whatever file of settings.
const SETTINGS: &[(&str, &str)] = &[
    ("mp.jwt.verify.publickey.algorithm", "MicroProfile JWT"),
    ("mp.jwt.decrypt.key.algorithm", "MicroProfile JWT"),
    ("smallrye.jwt.verify.algorithm", "SmallRye JWT"),
    ("smallrye.jwt.new-token.signature-algorithm", "SmallRye JWT"),
    ("allowed_signature_algorithms", "Elasticsearch JWT realm"),
];
/// Documented as values, by library.
const BUILDS: &[(&str, &str)] = &[("SigningPackage", "new")];
const NAMED: &[(&str, &str)] = &[("appsettings", "ASP.NET Core configuration"), ("application", "Spring Boot configuration"), ("bootstrap", "Spring Boot configuration")];

/// Types and calls that a library documents as the configuration of its handshake, its signature or its key.
fn documented(ext: &str) -> &'static [&'static str] {
    match ext {
        ".go" => &["tls.Config", "ssh.Config", "ssh.ClientConfig", "ssh.ServerConfig", "jose.SigningKey", "x509.Certificate", "x509.CertificateRequest",
            "x509.RevocationList", "packet.Config", "AppendCertsFromPEM", "CertificatePrivateKey"],
        _ if cpp(ext) => &["EVP_KEM_fetch", "EVP_SIGNATURE_fetch", "EVP_KEYMGMT_fetch", "EVP_KEYEXCH_fetch", "EVP_ASYM_CIPHER_fetch", "EVP_PKEY_CTX_new_from_name", "EVP_PKEY_Q_keygen", "OQS_KEM_new", "OQS_SIG_new"],
        _ if JS.contains(&ext) => &["setProtectedHeader", "createSecureContext", "createServer", "createConnection", "generateKey", "importKey"],
        ".rs" => &["Validation.new", "Header.new", "Preferred"],
        ".java" => &["initialize"],
        ".kt" => &["initialize"],
        ".py" => &["AsyncClient", "ClientSession", "SSLContext"],
        ".php" => &["openssl_pkey_new", "openssl_csr_new", "openssl_pkey_get_public", "openssl_pkey_get_private"],
        _ => &[],
    }
}

fn is_in(list: &[&str], word: &str) -> bool {
    list.contains(&word)
}

fn any(words: &[String], list: &[&str]) -> bool {
    words.iter().any(|w| is_in(list, w))
}

fn any_of_two(words: &[String], a: &[&str], b: &[&str]) -> bool {
    any(words, a) || any(words, b)
}

fn text_of<'v>(row: &'v Value, key: &str) -> &'v str {
    row.get(key).and_then(Value::as_str).unwrap_or("")
}

fn public(family: &str) -> bool {
    let family = family.to_uppercase();
    PUBLIC.iter().any(|p| family.starts_with(p))
}

fn named_setting(line: &str) -> &'static str {
    let head = line.trim_matches([' ', '\t', '\r']);
    let head = head[..head.find(['=', ':']).unwrap_or(0)].trim_matches([' ', '\t', '"', '\'']);
    SETTINGS.iter().find(|(key, _)| head.strip_suffix(key).is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))).map_or("", |s| s.1)
}

/// The words that stand as a key in a JSON or a YAML document.
fn holds(lines: &[String], needs: &[&str]) -> bool {
    needs.iter().all(|need| {
        lines.iter().any(|line| {
            let mut pieces: Box<dyn Iterator<Item = &str>> = if line.contains('"') { Box::new(line.split(',')) } else { Box::new(std::iter::once(line.as_str())) };
            pieces.any(|piece| {
                piece.split_once(':').is_some_and(|(head, _)| head.trim_matches([' ', '\t', '\r', '{', '[', '-', '"', '\'']) == *need && head.chars().count() < 200)
            })
        })
    })
}

/// The kind of the document the line is in, by what it declares, or the empty string.
fn document(path: &str, lines: &[String], line: usize, known: &mut HashMap<usize, &'static str>) -> &'static str {
    let name = path.rsplit('/').next().unwrap().to_lowercase();
    if let Some((_, kind)) = NAMED.iter().find(|(start, _)| name.strip_prefix(start).is_some_and(|rest| rest.starts_with(['.', '-']))) {
        return kind;
    }
    let first = (0..line).rev().find(|n| lines[*n].starts_with("---")).map_or(0, |n| n + 1);
    let last = (line..lines.len()).find(|n| lines[*n].starts_with("---")).unwrap_or(lines.len());
    known.entry(first).or_insert_with(|| KINDS.iter().find(|(_, needs)| holds(&lines[first..last.max(first)], needs)).map_or("", |k| k.0))
}

fn file_word(word: &str) -> bool {
    word.contains('/') || word.trim_matches('.').contains('.') || word.starts_with('$')
}

/// The tool and its subcommand in a statement of a shell, where the family stands in the command itself or nowhere.
fn command(text: &str, family: &str) -> String {
    let text: String = text.chars().map(|c| if "=\"'`(),;[]{}@".contains(c) { ' ' } else if c.is_ascii() { c } else { '\u{1}' }).collect();
    let text = text.replace("\\n", " ").replace('|', " | ");
    let (mut tool, mut said, mut named, mut apart) = (String::new(), String::new(), family.starts_with("public-key"), false);
    for w in text.split_whitespace() {
        let low = w.to_ascii_lowercase();
        let bare = low.rsplit('/').next().unwrap();
        let bare = bare.strip_suffix(".exe").unwrap_or(bare).trim_matches(['$', '"', '\'']);
        if is_in(SAYS, &low) {
            tool.clear(); // || die "openssl genrsa failed"
            apart = true;
            continue;
        }
        if low == "|" || low == "&&" {
            apart = false;
            continue;
        }
        if apart {
            continue;
        }
        if is_in(TOOLS, bare) {
            tool = bare.to_string();
            continue;
        }
        if matches!(low.as_str(), "-newkey" | "genrsa") && tool.is_empty() {
            tool = "openssl".into();
        }
        if !tool.is_empty() && is_in(SUBCOMMANDS, &low) && said.is_empty() {
            said = format!("{tool} {low}");
            named |= is_in(DEFAULTED, &low);
        }
        named |= !file_word(w) && hits(w, &low, 0, w.len(), family).iter().any(|h| *h >= 0);
    }
    if named { said } else { String::new() }
}

fn of_command(p: Option<&Places>, path: &str, lines: &[String], line: usize, family: &str) -> String {
    let name = path.rsplit('/').next().unwrap().to_lowercase();
    let section = name.strip_suffix(".in").unwrap_or(&name).rsplit_once('.').map_or("", |x| x.1);
    let text = lines[line].trim_start_matches([' ', '\t']);
    if section.len() == 1 && (b'1'..=b'8').contains(&section.as_bytes()[0]) || ["\\f", ".B", ".I"].iter().any(|x| text.starts_with(x)) {
        return String::new(); // a page of a manual shows the command
    }
    let goes_on = |n: usize| lines[n].trim_end().ends_with('\\');
    let (mut first, mut last) = (line, line);
    while first > 0 && goes_on(first - 1) && line - first < 30 {
        first -= 1;
    }
    while last + 1 < lines.len() && goes_on(last) && last - line < 30 {
        last += 1;
    }
    if let Some(p) = p {
        let (start, end) = p.f.span(line);
        let at = hits(&p.f.text, &p.low, start, end, family).into_iter().find(|h| *h >= 0).map_or(start, |h| h as usize);
        if let Some(string) = p.f.string_at(at) {
            let opener = p.opener(string.0 as i64);
            if opener >= 0 && p.char(opener) == b'{' && p.block(opener) == "literal" && !p.key(opener, string.0 as i64).is_empty() {
                return String::new(); // {"command": "ssh-keygen ..."}: a text that is shown
            }
        }
    }
    let whole: Vec<&str> = lines[first..=last].iter().map(|x| x.trim_end()).map(|x| x.strip_suffix('\\').unwrap_or(x)).collect();
    command(&whole.join(" "), family)
}

fn name_of(p: &Places, called: (i64, i64)) -> String {
    let all = p.segments(called.0, called.1);
    all[all.len().saturating_sub(2)..].join(".")
}

/// `_untyped`: `var pub string = ...` in Go: the name stands before its type.
fn untyped<'t>(p: &Places, left: &str, names: Vec<&'t str>) -> Vec<&'t str> {
    if p.ext() == ".go" && !left.contains(',') { names.into_iter().find(|w| !matches!(*w, "var" | "const")).into_iter().collect() } else { names }
}

fn known_name(p: &Places, name: &str) -> bool {
    let last = name.rsplit('.').next().unwrap();
    crate::offers::is_a_setter(last) || is_in(documented(p.ext()), last) || is_in(documented(p.ext()), name)
}

fn value_made(words: &[String]) -> bool {
    let Some(last) = words.last() else { return true };
    is_in(VALUES, last) && !any_of_two(words, KEYED, &["signature", "jwt"]) || words[0] == "build" && last == "token"
}

fn signs(words: &[String]) -> bool {
    words.iter().any(|w| w.starts_with("sign") && w != "signal") // Signable::new(...), signed_request(...)
}

/// Whether the call signs, verifies, creates a key or a token, or negotiates, by its name or its library's documentation.
fn operates(p: &Places, called: (i64, i64), opener: i64) -> bool {
    let all = p.segments(called.0, called.1);
    let last = all[all.len() - 1];
    let words = words_of(last);
    if known_name(p, &name_of(p, called)) {
        return true;
    }
    if value_made(&words) || p.defines(called.0, called.1, opener) {
        return false;
    }
    let owner = if all.len() > 1 { words_of(all[all.len() - 2]) } else { vec![] };
    if words.len() == 1 && matches!(words[0].as_str(), "encode" | "decode") && any(&owner, ENCODES) {
        return false; // BASE64.encode(...), json.decode(...)
    }
    let whole: Vec<String> = words.iter().chain(&owner).cloned().collect();
    let loads = is_in(LOADS, &words[0]) && any(&whole, KEYS); // key.ImportFromPem(PEM), pem.Decode([]byte(PEM))
    if is_in(WEAKER, &words[0]) && !signs(&whole) && !whole.iter().any(|w| is_in(OF_WHAT, w) || is_in(OPERATES, w) && w != "encode" && w != "decode") {
        return false; // parse_settings({...}), new Thing({...})
    }
    if loads {
        return true;
    }
    let does = p.does(called);
    if matches!(does, "compare" | "log" | "test" | "free" | "accessor" | "cast") {
        return matches!(does, "accessor" | "cast") && is_in(OPERATES, &words[0]);
    }
    if does == "holder" || p.names_only(last) {
        return false;
    }
    does == "use" || any(&words, OPERATES) || signs(&words)
}

fn part<'t>(p: &'t Places, a: i64, b: i64) -> &'t str {
    let len = p.f.text.len();
    let (a, b) = (a.clamp(0, len as i64) as usize, b.clamp(0, len as i64) as usize);
    if a < b { &p.f.text[a..b] } else { "" }
}

/// `options={"verify_signature": False}` or `verify=False` among the arguments.
fn verifies_nothing(p: &Places, opener: i64) -> bool {
    let text = part(p, opener, p.close(opener)).replace(' ', "").replace('\'', "\"");
    ["\"verify_signature\":False", "verify_signature:false", "\"verify_signature\"=>false", "verify=False"].iter().any(|x| text.contains(x))
}

/// `Config{algorithm: RS256, private_key: key}`, `signingKey{algorithm: RS256, key: key}`: a private key in a variable, or
/// any key where the type says that it signs.
fn binds_a_key(p: &Places, opener: i64, made: &str) -> bool {
    let signs = !made.is_empty() && signs(&words_of(made.rsplit('.').next().unwrap()));
    let mut from = opener + 1;
    p.pieces(opener).into_iter().any(|bare| {
        from += p.cut(from, p.f.bare.len() as i64).find(bare).unwrap_or(0) as i64;
        let piece = part(p, from, from + bare.len() as i64); // {"SIGNING_KEY": key}
        from += bare.len() as i64;
        let at = [piece.find(':'), piece.find('=')].into_iter().flatten().filter(|i| *i > 0).min();
        let name = at.map_or(piece, |at| piece[..at].trim_matches([' ', '\t', '\r', '\n', '"', '\'']));
        let value = at.map_or(piece, |at| piece[at + 1..].trim_matches([' ', '\t', '\r', '\n', '>', '&']));
        let words = words_of(name);
        words.last().is_some_and(|w| w == "key")
            && (signs || any(&words, &["private", "priv", "signing", "secret"]))
            && value.starts_with(|c: char| c.is_ascii_alphabetic())
            && !matches!(value, "nil" | "null" | "None" | "undefined" | "true" | "false")
    })
}

/// Where the literal of this bracket begins, with its type: `&tls.Config{`, `[]string{`.
fn start_of(p: &Places, opener: i64) -> i64 {
    let mut at = p.before(opener);
    if p.char(opener) != b'{' || !(wordy(p.char(at)) || p.char(at) == b']') || p.word_before(opener) == "return" {
        return opener;
    }
    let mut start = if wordy(p.char(at)) { p.chain(at).0 } else { at + 1 };
    at = p.before(start);
    while matches!(p.char(at), b']' | b'*' | b'&') {
        start = if p.char(at) == b']' { p.opener(at) } else { at };
        at = p.before(start);
    }
    start
}

fn refused(p: &Places, called: (i64, i64), opener: i64) -> bool {
    matches!(p.last(called), "if" | "while" | "for" | "switch" | "return" | "await" | "typeof") || verifies_nothing(p, opener)
}

/// The operation that takes the value written at [a, b), and where the value or the name that holds it stands.
fn taken(p: &Places, a: i64, depth: usize, member: &str) -> Taken {
    let (mut a, mut member) = (a, member.to_string());
    for _ in 0..12 {
        let opener = p.opener(a);
        let kind = p.char(opener);
        if kind == b'(' {
            let Some(called) = p.callee(opener) else {
                if p.cut(p.statement(a), a).contains('=') {
                    break; // var ( pub = "..." )
                }
                a = opener;
                continue;
            };
            if refused(p, called, opener) {
                return None;
            }
            if operates(p, called, opener) {
                return Some((name_of(p, called), a));
            }
            let does = p.does(called);
            let words = words_of(p.last(called));
            if !member.is_empty() && !matches!(does, "compare" | "log" | "test" | "free") && !words.first().is_some_and(|w| is_in(STORES, w)) && !p.defines(called.0, called.1, opener) {
                return Some((format!("{}, {member}", name_of(p, called)), a));
            }
            if !matches!(does, "holder" | "contain") && !value_made(&words) {
                return None;
            }
            a = called.0;
            if p.word_before(a) == "new" {
                a = p.before(a) - 2;
            }
            continue;
        }
        if kind == b'[' || kind == b'{' && p.block(opener) == "literal" {
            let typed = wordy(p.char(p.before(opener)));
            if kind == b'[' && typed && p.before(opener) == opener - 1 {
                return None; // table[ALG]
            }
            let key = p.key(opener, a);
            if is_in(OPTIONS, &key) {
                return Some((key, a));
            }
            if !key.is_empty() && is_in(MEMBERS, &flat(&key)) {
                member = flat(&key);
            }
            let start = start_of(p, opener);
            let made = if start < opener && typed { name_of(p, p.chain(p.before(opener))) } else { String::new() };
            if !made.is_empty() && known_name(p, &made) {
                return Some((made, a));
            }
            if kind == b'{' && !key.is_empty() && binds_a_key(p, opener, &made) {
                let last = made.rsplit('.').next().unwrap();
                return Some((format!("{} with its key", if last.is_empty() { "object" } else { last }), a));
            }
            a = start;
            if p.word_before(a) == "new" {
                a = p.before(a) - 2;
            }
            continue;
        }
        break;
    }
    if depth > 2 {
        return None;
    }
    let head = p.cut(p.statement(a), a).trim_end_matches(BLANK);
    if split(head) == ["return"] {
        return given_back(p, a, depth, &member);
    }
    let rest = head.strip_suffix('=')?;
    if rest.ends_with(['=', '!', '<', '>']) {
        return None;
    }
    handed_on(p, a, rest.trim_end_matches(BEFORE_A_SIGN), depth, &member, false)
}

/// The operation of the same file that takes what the function around gives back: `verify(paramsFor(alg), key, ...)`.
fn given_back(p: &Places, a: i64, depth: usize, member: &str) -> Taken {
    let (kind, first, last) = p.scope(a);
    if kind != "function" {
        return None;
    }
    let start = if p.ext() == ".py" { first } else { p.statement(first) };
    let next = |from: i64| p.cut(from, last).find('(').map(|i| from + i as i64);
    let mut opener = next(start)?;
    if p.word_before(opener) == "func" {
        opener = next(p.close(opener) + 1)?; // func (s *Signer) name(
    }
    if opener > first && p.ext() != ".py" || !wordy(p.char(p.before(opener))) {
        return None;
    }
    let name = p.last(p.chain(p.before(opener)));
    if name.len() < 2 {
        return None;
    }
    let mut seen = 0;
    for (at, _) in p.f.bare.match_indices(name) {
        if seen >= 200 {
            break;
        }
        let i = at as i64;
        if !wordy(p.char(i - 1)) && p.char(p.after(i + name.len() as i64)) == b'(' && !(start <= i && i < last) {
            seen += 1;
            let said = taken(p, p.chain(i).0, depth + 1, member);
            if said.is_some() {
                return said;
            }
        }
    }
    None
}

fn typed_after(ext: &str) -> bool {
    matches!(ext, ".py" | ".rs" | ".kt" | ".swift") || JS.contains(&ext)
}

/// The operation of the same file that takes the variable the value is given to: `const options = {...}; sign(options)`,
/// `settings.security[:signature_method] = RSA_SHA256; create_params(settings)`.
fn handed_on(p: &Places, a: i64, left: &str, depth: usize, member: &str, constant: bool) -> Taken {
    let base = p.statement(a);
    let mut left = left;
    if typed_after(p.ext()) && !left.contains('[') {
        left = left.split(':').next().unwrap(); // const options: Options = {
    }
    let b = left.as_bytes();
    let owner = (0..b.len()).find(|i| matches!(b[*i], b'.' | b'[') && !left[..*i].trim_matches(BLANK).is_empty() || b[*i..].starts_with(b"->")).map_or("", |i| &left[..i]);
    let mut names = split(if owner.is_empty() { left } else { owner });
    if owner.is_empty() {
        names = untyped(p, left, names);
    }
    let mut name = *names.last()?;
    if p.ext() == ".php" && names.iter().any(|w| matches!(*w, "private" | "protected" | "public")) {
        name = name.trim_start_matches('$'); // $this->alg
    }
    if names.iter().any(|x| any(&words_of(x), REFUSES)) {
        return None;
    }
    let all = split(left);
    if !owner.is_empty() && matches!(name, "self" | "this" | "$this") {
        name = split(&left[owner.len()..]).first().copied().unwrap_or("");
    } else if owner.is_empty() && !constant && (all.contains(&"const") && !JS.contains(&p.ext()) || all.contains(&"final") && all.contains(&"static")) {
        return None; // a constant: its reader has a row of its own
    }
    if name.is_empty() {
        return None;
    }
    let key = all.last().copied().unwrap_or("");
    let member = if !owner.is_empty() && member.is_empty() && any(&words_of(key), CHOSEN) { key } else { member }; // settings.security[:signature_method] = ...
    let scope = p.scope(a);
    let (first, last) = if scope.0 == "function" && (owner.is_empty() || !matches!(name, "self" | "this")) { (scope.1, scope.2) } else { (0, p.f.bare.len() as i64) };
    if name.len() < 2 && scope.0 != "function" {
        return None;
    }
    let mut seen = 0;
    for (at, _) in p.cut(first, last).match_indices(name) {
        if seen >= 200 {
            break;
        }
        let i = first.max(0) + at as i64;
        if wordy(p.char(i - 1)) || wordy(p.char(i + name.len() as i64)) || base <= i && i < a {
            continue;
        }
        seen += 1;
        let (x, y) = p.chain(i);
        let n = p.after(y);
        if p.char(n) == b'=' && !matches!(p.char(n + 1), b'=' | b'>') {
            continue;
        }
        if (p.char(p.after(y)) != b'(' || is_in(CONVERTS, p.last((x, y)))) && p.opener(x) >= 0
            && let Some(said) = taken(p, x, depth + 1, member)
        {
            return Some((said.0, x));
        }
    }
    None
}

/// Where the line names the algorithm, by its name, its key or its COSE number, or the constant that holds it.
fn spots(p: &Places, start: usize, end: usize, row: &Value, moved: &str) -> Vec<(i64, i64)> {
    if !moved.is_empty() {
        let at = p.f.bare[start..end].match_indices(moved).map(|(at, _)| (start + at) as i64).find(|at| !wordy(p.char(at - 1)) && !wordy(p.char(at + moved.len() as i64)));
        return at.map(|at| p.chain(at)).into_iter().collect();
    }
    let family = family_of(row);
    let mut out = vec![];
    for h in hits(&p.f.text, &p.low, start, end, family) {
        if h >= 0 && !(space(p.f.code.as_bytes()[h as usize]) && !space(p.f.text.as_bytes()[h as usize])) {
            let spot = p.f.string_at(h as usize).map_or_else(|| p.chain(h), |s| (s.0 as i64, s.1 as i64));
            if !out.contains(&spot) {
                out.push(spot);
            }
        }
    }
    let description = text_of(row, "description");
    let written = match text_of(row, "use_reason") {
        "key_material" => "-----BEGIN",
        _ if description.contains(" COSE ") => description.rsplit('(').next().unwrap().trim_end_matches(')'),
        _ => "",
    };
    if out.is_empty() && !written.is_empty()
        && let Some(at) = p.f.text[start..end].find(written).map(|i| i + start)
    {
        let s = p.f.string_at(at).unwrap_or((at, at + written.len()));
        out.push((s.0 as i64, s.1 as i64));
    }
    out
}

/// `const X = ...`, `static final String X = ...`, `#define X ...`: the row stands at a name.
fn is_constant(p: &Places, a: i64) -> bool {
    let line = |to: i64| p.cut(0, to).rfind('\n').map_or(0, |i| i as i64 + 1);
    let mut k = line(a);
    while k > 1 && p.char(k - 2) == b'\\' {
        k = line(k - 1);
    }
    if p.cut(k, a).trim_start_matches([' ', '\t']).starts_with('#') && !matches!(p.ext(), ".py" | ".rb" | ".sh" | ".php") {
        return true;
    }
    let words = split(p.cut(p.statement(a), a));
    words.contains(&"const") && !JS.contains(&p.ext()) || words.contains(&"final") && words.contains(&"static")
}

fn asserted(p: &Places, a: i64) -> bool {
    let head = p.cut(p.statement(a), a);
    matches!(split(head).first(), Some(&("assert" | "expect"))) || head.contains("==") || head.contains("!=")
}

/// `read_certificate("invalid_rsa_private_key2")`: the text names a file or a record, not an algorithm.
fn fixture(p: &Places, spot: (i64, i64), called: (i64, i64)) -> bool {
    let words = words_of(p.last(called));
    if p.f.string_at(spot.0 as usize).is_none() || !words.first().is_some_and(|w| matches!(w.as_str(), "read" | "load" | "get" | "open" | "fixture")) {
        return false;
    }
    let said: Vec<String> = split(part(p, spot.0 + 1, spot.1 - 1)).into_iter().flat_map(words_of).collect();
    said.len() > 2 && any(&said, &["key", "certificate", "cert", "private", "public"])
}

/// What the call around says; `argument` where only the first reading saw it.
fn of_argument(p: &Places, spots: &[(i64, i64)]) -> String {
    for spot in spots {
        let opener = p.opener(spot.0);
        let Some(called) = Some(opener).filter(|o| *o >= 0 && p.char(*o) == b'(').and_then(|o| p.callee(o)) else { return "argument".into() };
        if p.f.string_at(spot.0 as usize).is_some() && part(p, spot.0, spot.1).contains('<') {
            continue; // fromString('<EncryptionMethod Algorithm="...">'): a document
        }
        let words = words_of(p.last(called));
        if verifies_nothing(p, opener) || fixture(p, *spot, called) || any(&words, &["hash"]) && !any(&words, KEYED) {
            continue;
        }
        return name_of(p, called);
    }
    if spots.is_empty() { "argument".into() } else { String::new() }
}

fn left_of<'p>(p: &'p Places, a: i64) -> &'p str {
    p.cut(p.statement(a), a).split('=').next().unwrap()
}

fn of_code(p: &Places, row: &Value, line: usize) -> String {
    let (start, end) = p.f.span(line);
    let reason = text_of(row, "use_reason");
    let moved = moved_by(row);
    let spots = spots(p, start, end, row, moved);
    let by = |a: i64| taken(p, a, 0, "").map(|said| said.0);
    if reason == "argument_of_an_operation" {
        return of_argument(p, &spots);
    }
    if reason == "callback" {
        return if spots.iter().any(|s| p.word_before(p.opener(s.0)) == "typeof") { "" } else { "callback" }.into();
    }
    if !moved.is_empty() {
        return spots.iter().find_map(|s| by(s.0)).unwrap_or_default();
    }
    if reason == "offered" {
        return if spots.iter().any(|s| is_constant(p, s.0)) { "" } else { "offered" }.into();
    }
    for (a, b) in spots {
        if of_saml(p, a) {
            return "python3-saml and php-saml".into();
        }
        if asserted(p, a) {
            continue;
        }
        let n = p.after(b);
        if p.char(n) == b'{' && p.block(n) == "literal" && binds_a_key(p, n, p.last((a, b))) {
            return "object with its key".into(); // Algorithm::RS256 { private_key, public_key }
        }
        let left = left_of(p, a);
        if reason == "constant_of_an_operation" && p.cut(p.statement(a), a).contains('=') && p.opener(a) == p.opener(p.statement(a)) && !left.contains(['.', '[']) && !left.contains("->") {
            continue; // kp = context.ES256: another name for it
        }
        if let Some(said) = by(a) {
            return said;
        }
    }
    String::new()
}

fn elsewhere(p: &Places, line: usize, row: &Value) -> Option<(usize, String, String)> {
    let (start, end) = p.f.span(line);
    for (a, _) in spots(p, start, end, row, "") {
        let mut a = a;
        loop {
            let opener = p.opener(a);
            if opener < 0 || p.cut(p.statement(a), a).contains('=') || !(p.char(opener) == b'[' || p.char(opener) == b'(' && p.callee(opener).is_none()) {
                break;
            }
            a = start_of(p, opener); // X = ["ssh-rsa", ...], x = (A if y else B)
        }
        let left = left_of(p, a).trim_end_matches(BEFORE_A_SIGN);
        let names = untyped(p, left, split(if typed_after(p.ext()) { left.split(':').next().unwrap() } else { left }));
        let Some(name) = names.last() else { continue };
        if left.contains('.') || left.contains("->") || !p.cut(p.statement(a), a).contains('=') {
            continue;
        }
        if let Some((said, at)) = handed_on(p, a, left, 1, "", true) {
            let there = p.f.line_of(at as usize);
            if there != line {
                return Some((there, name.to_string(), said));
            }
        }
    }
    None
}

/// Where the operation stands that a row at a constant or at a key belongs to.
fn operation_of(p: &Places, path: &str, line: usize, row: &Value, whose: &Where) -> Option<Moved> {
    let (reason, family) = (text_of(row, "use_reason"), text_of(row, "algorithm"));
    if !matches!(reason, "offered" | "constant_of_an_operation" | "key_material") || family.is_empty() {
        return None;
    }
    let here = if reason == "offered" { None } else { elsewhere(p, line, row) };
    here.map(|(there, name, said)| (path.to_string(), there, name, said)).or_else(|| {
        let (file, there, name) = whose.get(&(path.to_string(), line + 1, family.to_string()))?;
        (!name.is_empty() && (file != path || *there != line)).then(|| (file.clone(), *there, name.clone(), "offered".to_string()))
    })
}

// -- a declaration, a refused call, a value that is built (W23) ------------------------------------

/// The constant, the variable or the macro the row was read through.
fn moved_by(row: &Value) -> &str {
    let description = text_of(row, "description");
    ["; read through the constant ", "; read through the variable ", "; read through the macro "]
        .iter()
        .find_map(|way| description.split_once(way).map(|x| x.1).filter(|x| !x.is_empty()))
        .map_or("", |x| x.split(' ').next().unwrap())
}

fn string_at(p: &Places, a: i64) -> Option<(i64, i64)> {
    p.f.string_at(usize::try_from(a).ok()?).map(|s| (s.0 as i64, s.1 as i64))
}

fn in_macro(p: &Places, a: i64) -> bool {
    let line = |to: i64| p.cut(0, to).rfind('\n').map_or(0, |i| i as i64 + 1);
    let mut k = line(a);
    while k > 1 && p.char(k - 2) == b'\\' {
        k = line(k - 1);
    }
    p.cut(k, a).trim_start_matches([' ', '\t']).starts_with('#')
}

/// Whether the brackets of a C++ declaration hold values: `Signer s(key, 3);` makes an object.
fn given(p: &Places, opener: i64) -> bool {
    let pieces = p.pieces(opener);
    if pieces == [""] || pieces == ["void"] {
        return false;
    }
    let value = |x: &&str| {
        x.starts_with(|c: char| matches!(c, '"' | '\'' | '&' | '-' | '!') || c.is_ascii_digit()) || x.contains('(') && !["(*", "(^", "(&", "<", "__attribute__"].iter().any(|w| x.contains(w))
    };
    pieces.iter().any(value) || !pieces.iter().any(|x| split(x).len() > 1 || x.contains(['*', '&']))
}

/// From behind the parameters: whether a `;` comes before a body or a value.
fn ends_there(p: &Places, n: i64) -> bool {
    let mut n = n;
    for _ in 0..40 {
        let c = p.char(n);
        let arrow = p.cut(n, n + 2) == "->";
        if c == b';' || c == 0 {
            return c == b';';
        }
        if matches!(c, b'(' | b'[') {
            n = p.after(p.close(n) + 1);
        } else if wordy(c) {
            while wordy(p.char(n)) {
                n += 1;
            }
            n = p.after(n);
        } else if c == b'=' {
            n = p.after(n + 1);
            if !(p.char(n) == b'0' || p.cut(n, n + 7) == "default" || p.cut(n, n + 6) == "delete") {
                return false;
            }
        } else if b"-<>&*:.!?,+".contains(&c) && matches!(p.ext(), ".rs" | ".php") || arrow {
            n = p.after(n + if arrow { 2 } else { 1 });
        } else {
            return false;
        }
    }
    false
}

/// Whether the word at `a` stands in a function's declaration without a body: its name or its parameters.
fn declares(p: &Places, path: &str, a: i64) -> bool {
    let low = path.to_lowercase();
    if STUBS.iter().any(|x| low.ends_with(x)) {
        return true;
    }
    let n = p.after(p.chain(a).1);
    let mut outer = if p.char(n) == b'(' && string_at(p, a).is_none() { n } else { -1 };
    let mut around = p.opener(a);
    while around >= 0 && matches!(p.char(around), b'(' | b'[') {
        if p.char(around) == b'(' {
            outer = around;
        }
        around = p.opener(around);
    }
    let Some(called) = Some(outer).filter(|o| *o >= 0).and_then(|o| p.callee(o)) else { return false };
    let (start, behind) = (called.0, p.after(p.close(outer) + 1));
    let before = p.word_before(start);
    let head = split(p.cut(p.statement(start), start));
    let holder = if around >= 0 { p.first_word(p.statement(around)) } else { "" };
    let ext = p.ext();
    if cpp(ext) || matches!(ext, ".java" | ".cs") {
        let at = p.before(start);
        let c = p.char(at);
        if !(wordy(c) || matches!(c, b'*' | b'&' | b'>' | b']'))
            || is_in(NOT_TYPE, before)
            || is_in(CONTROL, before)
            || !before.is_empty() && before.bytes().all(|c| c.is_ascii_digit())
            || matches!(p.cut((at - 1).max(0), at + 1), "=>" | "->")
            || p.in_function(start)
            || cpp(ext) && (in_macro(p, start) || given(p, outer))
        {
            return false;
        }
        return ends_there(p, behind);
    }
    if matches!(ext, ".rs" | ".php") {
        return is_in(FUNCTION_WORD, before) && ends_there(p, behind);
    }
    if JS.contains(&ext) {
        return holder == "interface" || head.contains(&"abstract") || head.contains(&"declare");
    }
    match ext {
        ".go" => around >= 0 && p.word_before(around) == "interface",
        ".swift" => holder == "protocol",
        ".kt" | ".kts" if is_in(FUNCTION_WORD, before) => {
            let len = p.f.bare.len() as i64;
            let end = p.cut(behind - 1, len).find('\n').map_or(len, |i| behind - 1 + i as i64);
            let rest = p.cut(p.close(outer) + 1, end);
            (holder == "interface" || head.contains(&"abstract") || head.contains(&"external")) && !rest.contains(['{', '='])
        }
        ".py" if before == "def" => {
            let close = p.close(outer);
            p.cut(close, p.f.bare.len() as i64).find(':').is_some_and(|i| {
                let at = p.after(close + i as i64 + 1);
                p.cut(at, at + 3) == "..."
            })
        }
        _ => false,
    }
}

/// Where the last statement of the block begins, or -1.
fn last_statement(p: &Places, opener: i64) -> i64 {
    let mut last = p.before(p.close(opener));
    while last > opener && p.char(last) == b';' {
        last = p.before(last);
    }
    if last > opener && matches!(p.char(last), b')' | b']' | b'}') {
        last = p.opener(last);
    }
    if last > opener { p.statement(last) } else { -1 }
}

/// Whether the block holds one statement.
fn alone(p: &Places, opener: i64) -> bool {
    last_statement(p, opener) == p.after(opener + 1)
}

/// `with pytest.raises(X):` over this statement alone, in Python: the text of what is expected.
fn with_raises(p: &Places, a: i64) -> Option<String> {
    let n = p.f.line_of(p.statement(a) as usize);
    let depth = p.indent(n).filter(|d| *d > 0)?;
    let own = |line: usize| p.indent(line).filter(|_| p.opener(p.f.span(line).0 as i64) < 0);
    let up = (0..n).rev().find(|k| own(*k).is_some())?;
    let less = own(up).filter(|d| *d < depth)?;
    let (start, end) = p.f.span(up);
    let start = (start + less) as i64;
    let opener = start + p.cut(start, end as i64).find('(')? as i64;
    let called = p.callee(opener)?;
    if p.first_word(start) != "with" || !is_in(RAISES, p.last(called)) {
        return None;
    }
    let down = (n + 1..p.f.starts.len()).find(|k| own(*k).is_some());
    down.is_none_or(|k| own(k).is_some_and(|d| d < depth)).then(|| part(p, opener, p.close(opener)).to_string())
}

/// `#[should_panic]` over the function, where the statement is its last one.
fn panics(p: &Places, a: i64) -> Option<String> {
    let (kind, first, _) = p.scope(a);
    if p.ext() != ".rs" || kind != "function" {
        return None;
    }
    let head = part(p, p.statement(first), first);
    let at = head.find("should_panic")?;
    (last_statement(p, first) == p.statement(a)).then(|| head[at..].to_string())
}

/// What this call expects to be raised by the value written at `a` in its brackets, or None where it expects nothing.
fn expected(p: &Places, called: (i64, i64), opener: i64, a: i64) -> Option<String> {
    let names = p.segments(called.0, called.1);
    let last = names[names.len() - 1];
    if JS.contains(&p.ext()) {
        if last != "expect" {
            return None;
        }
        let n = p.after(p.close(opener) + 1);
        let said = if p.char(n) == b'.' { p.chain(n + 1) } else { (n, n) };
        let words = p.segments(said.0, said.1);
        if words.contains(&"not") || !(words.first() == Some(&"rejects") || words.last().is_some_and(|w| w.starts_with("toThrow"))) {
            return None;
        }
        let n = p.after(said.1);
        return Some(if p.char(n) == b'(' { part(p, n, p.close(n)).to_string() } else { String::new() });
    }
    if !is_in(RAISES, last) && !(p.ext() == ".cs" && is_in(THROWS, last) && names.len() > 1 && names[names.len() - 2] == "Assert") {
        return None;
    }
    if last == "XCTAssertThrowsError" {
        return Some(String::new());
    }
    let first = p.cut(opener, a).find(',').map_or("", |i| part(p, opener, opener + i as i64));
    Some(format!("{}{first}", part(p, called.1, opener)))
}

/// Whether the call around the word is the one that the test expects to be refused: nothing else stands in what it watches,
/// and a call among the arguments, which runs, is not meant.
fn is_refused(p: &Places, a: i64, b: i64) -> bool {
    let text = string_at(p, a).is_some();
    let behind = p.after(b);
    let own = p.char(behind) == b'(' && !text;
    let mut last_call = if own { behind } else { -1 };
    let mut names: Vec<&str> = if text { vec![] } else { vec![p.last((a, b))] };
    let runs = own && operates(p, (a, b), behind);
    let (mut i, mut crossed, mut said) = (a, 0, None);
    for _ in 0..16 {
        let opener = p.opener(i);
        if opener < 0 {
            break;
        }
        let kind = p.char(opener);
        let from = std::mem::replace(&mut i, opener);
        if kind == b'(' && let Some(called) = p.callee(opener) {
            said = expected(p, called, opener, from);
            if said.is_some() {
                break;
            }
            crossed += 1;
            last_call = opener;
            names.push(p.last(called));
            i = called.0;
        } else if kind == b'{' && p.block(opener) != "literal" {
            let scope = p.scope(a);
            if p.ext() == ".rs" && scope.0 == "function" && scope.1 == opener {
                break;
            }
            if !alone(p, opener) {
                return false;
            }
        }
    }
    let said = said.or_else(|| if p.ext() == ".py" { with_raises(p, i) } else { panics(p, a) });
    let Some(said) = said else { return false };
    if crossed > 1 || crossed == 1 && runs {
        return false;
    }
    if last_call >= 0 {
        let mut n = p.after(p.close(last_call) + 1);
        if p.char(n) == b'.' && names.last().is_some_and(|x| any(&words_of(x), MAKES)) && !matches!(p.last(p.chain(n + 1)), "unwrap" | "expect") {
            return false; // RSA.generate(1024).sign(data): the key was made
        }
        while p.char(n) == b'.' {
            let to = p.chain(n + 1); // XMLVerifier().verify(...)
            if !matches!(p.last(to), "unwrap" | "expect") {
                names.push(p.last(to));
            }
            n = p.after(to.1);
            if p.char(n) != b'(' {
                break;
            }
            n = p.after(p.close(n) + 1);
        }
    }
    !names.iter().any(|x| any(&words_of(x), VERIFIES)) || split(&said).into_iter().any(|x| any(&words_of(x), OF_THE_KEY))
}

/// A structure or a value by its library's documentation: asn1tools `encode("PublicKeyInfo", {...})`, `SigningPackage::new(...)`.
fn only_built(p: &Places, a: i64, b: i64) -> bool {
    let mut opener = p.opener(a);
    if p.ext() == ".rs" {
        let names = p.segments(a, b);
        if let [.., of, last] = names[..]
            && BUILDS.contains(&(of, last))
            && p.char(p.after(b)) == b'('
        {
            return true;
        }
        return p.char(opener) == b'(' && p.callee(opener).is_some_and(|called| is_in(REGISTERS, p.last(called)));
    }
    if p.ext() != ".py" || !p.f.code.contains("asn1tools") {
        return false;
    }
    // a tuple, a length
    while opener >= 0 && (p.char(opener) != b'(' || p.callee(opener).is_none_or(|called| p.last(called) == "len")) {
        opener = p.opener(opener);
    }
    if opener < 0 || !p.callee(opener).is_some_and(|called| p.last(called) == "encode") {
        return false;
    }
    string_at(p, p.after(opener + 1)).is_some_and(|first| {
        let n = p.after(first.1);
        p.char(n) == b',' && p.char(p.after(n + 1)) == b'{'
    })
}

/// `'security' => ['signatureAlgorithm' => ...]`: the settings of php-saml and python3-saml, as an array or a dictionary.
fn of_saml(p: &Places, a: i64) -> bool {
    let opener = p.opener(a);
    if !matches!(p.ext(), ".php" | ".py") || opener < 0 || p.key(opener, a) != "signatureAlgorithm" {
        return false;
    }
    let start = if p.char(opener) == b'(' { p.callee(opener).map_or(opener, |called| called.0) } else { opener };
    let around = p.opener(start);
    around >= 0 && p.key(around, start) == "security"
}

/// (label, reason) where every place of the line that gives the row its name is a declaration, refused or only built.
fn no_use(p: &Places, path: &str, row: &Value, line: usize) -> Option<(&'static str, &'static str)> {
    if text_of(row, "use_reason") == "key_material" {
        return None;
    }
    let (start, end) = p.f.span(line);
    let mut spots = spots(p, start, end, row, moved_by(row));
    if spots.is_empty() {
        spots.extend(p.f.bare[start..end].find('(').and_then(|i| p.callee((start + i) as i64))); // mbedtls_pk_sign( ...: no family in the name
    }
    if spots.is_empty() {
        return None;
    }
    if spots.iter().all(|s| declares(p, path, s.0)) {
        return Some(("mention", "declaration"));
    }
    if spots.iter().all(|s| is_refused(p, s.0, s.1)) {
        return Some(("not_established", REFUSED));
    }
    spots.iter().all(|s| only_built(p, s.0, s.1)).then_some(("not_established", BUILT))
}

/// A private key outside of tests, examples and templates is in use where its file is: a program or its configuration, a Secret.
fn deployed(category: &str, row: &Value, text: &str, ext: &str, kind: &str) -> bool {
    if text_of(row, "use_reason") != "key_material" || crate::headline::is_test(row) || category != "embedded_keys" && !text.contains("PRIVATE KEY-----") {
        return false;
    }
    let words: Vec<String> = split(text_of(row, "path")).into_iter().flat_map(words_of).collect();
    !any(&words, SAMPLES) && (!is_in(JSONISH, ext) || !kind.is_empty() || any(&words, CONFIGURES))
}

/// `secp256k1.schnorr.verify(...)`: the call names the scheme, and the line has its row.
fn names_schnorr(p: &Places, row: &Value, line: usize) -> bool {
    let (start, end) = p.f.span(line);
    let spots = spots(p, start, end, row, "");
    !spots.is_empty() && spots.iter().all(|s| string_at(p, s.0).is_none() && p.segments(s.0, s.1).contains(&"schnorr"))
}

fn key_file(ext: &str, lines: &[String]) -> bool {
    let first = lines.iter().map(|x| x.trim()).find(|x| !x.is_empty()).unwrap_or("");
    is_in(KEY_FILES, ext) || ["-----BEGIN", "ssh-", "ecdsa-sha2-", "sk-ssh-"].iter().any(|x| first.starts_with(x))
}

/// The operation, the command or the kind of the document that shows the use, or the empty string.
fn shown(p: Option<&Places>, (path, ext): (&str, &str), lines: &[String], line: usize, row: &Value, known: &mut HashMap<usize, &'static str>) -> String {
    let family = family_of(row);
    match (text_of(row, "use_reason"), p) {
        ("key_material", _) if key_file(ext, lines) => "key file".into(),
        ("key_material", Some(p)) => {
            let (start, end) = p.f.span(line);
            spots(p, start, end, row, "").iter().filter_map(|s| taken(p, s.0, 0, "").filter(|said| p.f.line_of(said.1 as usize) == p.f.line_of(s.0 as usize))).next().map_or(String::new(), |said| said.0)
        }
        ("command", _) if matches!(ext, ".ps1" | ".psm1") && calls_dotnet(&lines[line], family) == Some("command") => "a call of .NET".into(),
        ("command", _) => of_command(p, path, lines, line, family),
        ("setting", None) if is_in(JSONISH, ext) => Some(named_setting(&lines[line])).filter(|x| !x.is_empty()).unwrap_or_else(|| document(path, lines, line, known)).into(),
        ("setting", None) => if matches!(ext, ".t" | ".pl" | ".pm") && lines[line].split_whitespace().next() == Some("my") { "" } else { "directive" }.into(),
        (_, Some(p)) => of_code(p, row, line),
        _ => String::new(),
    }
}

fn family_of(row: &Value) -> &str {
    ["algorithm", "family", "key_algorithm"].iter().map(|k| text_of(row, k)).find(|x| !x.is_empty()).unwrap_or("")
}

enum Said {
    Shown(String),
    Elsewhere(Moved),
    Less(&'static str, &'static str),
    Nothing,
}

/// What shows the use of the first public-key row of the source at the place of this row.
fn same_place(evidence: &Map<String, Value>, category: &str, i: usize) -> Option<String> {
    let row = &evidence[category][i];
    evidence.get("source_code")?.as_array()?.iter().filter(|r| r["path"] == row["path"] && r["line"] == row["line"] && r["use"] == "use").find_map(|r| Some(r.get("use_shown_by")?.as_str()?.to_string()))
}

/// `use_shown_by` on the rows asked here that stay a use; the others are lowered, and `use_counts` is counted again.
pub fn label(evidence: &mut Map<String, Value>, counts: &mut Value, root: &Path, whose: &Where) {
    let mut by_file: HashMap<String, Vec<(&str, usize)>> = HashMap::new();
    for category in CATEGORIES {
        for (i, row) in evidence.get(category).and_then(Value::as_array).into_iter().flatten().enumerate() {
            if row["use"] == "use" && public(family_of(row)) && row["line"].is_i64() {
                by_file.entry(text_of(row, "path").to_string()).or_default().push((category, i));
            }
        }
    }
    let schnorr: HashSet<(&str, i64)> = evidence
        .get("source_code")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter(|r| r["algorithm"] == "Schnorr" && r["use"] == "use")
        .filter_map(|r| Some((r["path"].as_str()?, r["line"].as_i64()?)))
        .collect();
    let mut paths: Vec<String> = by_file.keys().cloned().collect();
    paths.sort();
    let read = |path: &str| std::fs::read(root.join(path)).ok().map(|raw| crate::text::splitlines(&crate::text::decode_text(&raw)));
    let answers = crate::text::par_map(&paths, |path| {
        let lines = read(path);
        let ext = crate::preproc::suffix_lower(path);
        let tree = crate::bodies::Tree::new(&[], Path::new(""), verb);
        let (mut file, mut known): (Option<Places>, _) = (None, HashMap::new());
        let mut out = vec![];
        for (category, i) in &by_file[path] {
            let row = &evidence[*category][*i];
            let line = row["line"].as_i64().unwrap() - 1;
            let seen = is_in(SEEN, text_of(row, "use_reason"));
            let there = lines.as_ref().filter(|l| line >= 0 && (line as usize) < l.len() && l[line as usize].chars().count() <= LONGEST_LINE);
            if file.is_none() && label_code(&ext) && ext != ".json"
                && let (Some(lines), true) = (&lines, there.is_some())
            {
                let p = Places::new(&lines.join("\n"), &ext, path, &tree);
                p.by_name.set(true); // the tree is not asked
                file = Some(p);
            }
            let less = file.as_ref().filter(|_| there.is_some()).and_then(|p| {
                let wrong = *category == "source_code" && family_of(row) == "ECDSA" && schnorr.contains(&(path.as_str(), line + 1)) && names_schnorr(p, row, line as usize);
                if wrong { Some(("mention", "wrong_family")) } else { no_use(p, path, row, line as usize) }
            });
            if let Some((label, reason)) = less {
                out.push((*category, *i, Said::Less(label, reason)));
                continue;
            }
            if seen {
                continue;
            }
            let said = match there {
                None => Said::Shown("not read again".into()),
                Some(lines) if crate::post::truthy(row.get("ike_group")) || READ.iter().any(|x| text_of(row, "description").contains(x)) || lines[line as usize].contains("/UA/SecurityPolicy#") => Said::Shown("rule of the product".into()),
                Some(lines) => {
                    let line = line as usize;
                    let shown = shown(file.as_ref(), (path, &ext), lines, line, row, &mut known);
                    let moves = || file.as_ref().and_then(|p| operation_of(p, path, line, row, whose));
                    if !shown.is_empty() {
                        Said::Shown(shown)
                    } else if let Some(there) = moves() {
                        Said::Elsewhere(there)
                    } else {
                        let kind = if is_in(JSONISH, &ext) { document(path, lines, line, &mut known) } else { "" };
                        if deployed(category, row, &lines[line], &ext, kind) { Said::Shown("private key in a deployed file".into()) } else { Said::Nothing }
                    }
                }
            };
            out.push((*category, *i, said));
        }
        out
    });
    let (mut moves, mut shown, mut changed) = (vec![], vec![], false);
    let mut answers: Vec<_> = answers.into_iter().flatten().collect();
    answers.sort_by_key(|(category, i, _)| (CATEGORIES.iter().position(|c| c == category), *i));
    for (category, i, said) in answers {
        let said = match said {
            Said::Nothing if matches!(category, "tls_groups" | "ssh_kex") => same_place(evidence, category, i).map_or(Said::Nothing, Said::Shown),
            said => said,
        };
        let row = &mut evidence[category][i];
        let (label, reason) = match said {
            Said::Shown(said) => {
                row["use_shown_by"] = json!(said);
                continue;
            }
            Said::Elsewhere((path, line, name, said)) => {
                shown.push((category, path.clone(), line + 1, row["algorithm"].clone(), said));
                let text = read(&path).and_then(|lines| lines.get(line).map(|x| x.trim().chars().take(200).collect())).unwrap_or_default();
                moves.push((category, i, (path, line, name, text)));
                ("mention", "constant")
            }
            Said::Nothing => ("not_established", REASON),
            Said::Less(label, reason) => (label, reason),
        };
        row["use"] = json!(label);
        row["use_reason"] = json!(reason);
        changed = true;
    }
    crate::narrowed::to_their_uses(evidence, moves, &mut []);
    for (category, path, line, algorithm, said) in shown {
        for row in evidence[category].as_array_mut().into_iter().flatten() {
            if row["path"] == json!(path) && row["line"] == json!(line) && row["algorithm"] == algorithm && row["use"] == "use" && row.get("use_shown_by").is_none() {
                row["use_shown_by"] = json!(said);
            }
        }
    }
    if changed {
        crate::unseen::count(evidence, counts);
    }
}

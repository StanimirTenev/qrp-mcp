"""A row of a public-key algorithm says `use` only where the scanner saw the operation, and says which one (W22). `scan` asks this
module last. It only lowers: a row without proof reads `not_established` with the reason `no_operation_seen` and stays where it was.

What gave the row its `use` decides what is asked:

* `operation`, `creates`, `key_of_an_operation`, `body_operates`, `function_of_a_table`, `object_of_an_operation`: a call of a known library, of a
  function named after the algorithm or of one whose body was read. Seen, and nothing more is asked.
* `argument_of_an_operation`: the call says it by its name; not where it makes a value (`new EncryptionMethod(...)`), takes the
  name of a file or a fixture, or only hashes (`createHash("RSA-SHA1")`: node:crypto, the digest of that signature).
* `option`: the object, map or keyword argument is followed outwards to the call that takes it, and through a variable of the
  same file. A call that signs, verifies, creates or negotiates is the proof; so is a type or a call that a library documents
  as its configuration (DOCUMENTED), a member `sign:` or `verify:` of the options, and an object that binds the algorithm to a
  key held in a variable. `jwt.decode(..., options={"verify_signature": False})` verifies nothing (PyJWT, `decode`).
* `setting`: a file of directives (nginx, HAProxy, OpenSSL, sshd, TOML), or a JSON or YAML document of a declared kind (KINDS), or a
  rule that reads the grammar of one product. Any other JSON, YAML, XML or list in the code is data.
* `constant_of_an_operation`, `offered`, `callback`: the row stands at the operation or in a list or a setting that is handed on; not
  at a constant, whose reader is a row of its own.
* `command`: a tool with a subcommand or an option that makes, signs, verifies or exchanges; not a message or a page of a manual.
* `key_material`: a key or a certificate in a source or a document is a key, unless it is written into the call that loads it. A
  key file keeps its row.

W23 adds, for the same rows only:

* a declaration is no call (`_declares`): a prototype, a method of an interface or a protocol, an abstract or a foreign function, a stub;
* a call that the test expects to be refused (`_refused`): it stands alone in `pytest.raises`, `assertThrows`, `expect(...).toThrow` and
  the like. A verification stays a use: it was done, whatever it answered, unless the expected error speaks of the key or the algorithm;
* a value that is only encoded or built, by the documentation of its library (`_only_built`);
* a private key in a file that is deployed is in use (`_deployed`).

No regular expression: the Rust twin (crates/qrpscan/src/proven.rs) reads the same bytes."""

from __future__ import annotations

from typing import Any, Callable

from . import headline, narrowed, offers, pathname
from .declared import _LONGEST_LINE
from .notuse import _calls_dotnet, _CONTROL, _CPP, _FUNCTION_WORD, _KEYED, _LABEL_CODE, _NOT_TYPE, _SPACE, _WORD, _flat, _hits, _lowered, _Places, _split, _words_of
from .unseen import _count

REASON = "no_operation_seen"
REFUSED = "expected_to_be_refused"
BUILT = "only_built"
_PUBLIC = ("RSA", "DSA", "ECDSA", "ECDH", "EC", "DH", "ED25519", "ED448", "EDDSA", "X25519", "X448", "ML-", "SLH-DSA", "FALCON", "FN-DSA", "SCHNORR",
           "ELGAMAL", "KYBER", "DILITHIUM", "NTRU", "HQC", "FRODOKEM", "XMSS", "LMS", "PUBLIC-KEY")
_SEEN = frozenset("operation creates key_of_an_operation body_operates function_of_a_table object_of_an_operation".split())
_GROUPS = frozenset({"tls_groups", "ssh_kex"})
_JSONISH = frozenset({".json", ".yaml", ".yml", ".xml", ".json5", ".jsonc", ".properties"})
# Words of a call that operates, beside those of `notuse`: `signed_request(...)`, `mintJwt(...)`.
_OPERATES = _KEYED | frozenset("""signed signing signer signature signatures verifier verification jwt jws jwe generate gen keygen genkey keypair encode
decode encrypter decrypter encryptor decryptor handshake negotiate connect listen dial token csr""".split())
# What a call makes where it only assembles a value.
_ENCODES = frozenset("base64 base32 base58 json hex url utf8 text yaml xml string bytes buffer encoder decoder".split())
# Words that begin or read something: an operation where the name also says of what.
_WEAKER = frozenset("""parse read load open check validate start begin prepare init setup build update compute request recover instance final finalize import from
accept shared new create make""".split())
_OF_WHAT = _KEYED | frozenset("""key keys keypair cert certs certificate certificates jwk jwks jwt jws jwe token signature signer verifier tls ssl ssh https client server
session connection context crypto cipher csr ca acme webcrypto pkcs12 pem der socket transport channel agent provider account""".split())
_LOADS = frozenset("import load decode parse from".split())
_KEYS = frozenset("pem der key keypair certificate jwk pkcs8 pkcs12 x509".split())
# Methods that give the same value in another type: `load(PEM.encode())`.
_CONVERTS = frozenset("encode getBytes toString to_string to_vec as_bytes as_ref as_str trim strip clone into copy unwrap".split())
_REFUSES = frozenset("blacklist blocklist denylist refused rejected forbidden disallowed banned weak insecure unsupported deprecated".split())
_VALUES = frozenset("""policy message element response header headers params parameters entry record object model descriptor identifier description
template spec schema document statement rule filter query view form column field attribute attributes""".split())
_MEMBERS = frozenset("sign verify signing encrypt decrypt derive".split())
_CHOSEN = frozenset("signature signing sign algorithm algorithms alg curve curves group groups kex padding cipher ciphers suites".split())
_STORES = frozenset("save store put insert append add push write dump dumps serialize".split())
# Types and calls that a library documents as the configuration of its handshake, its signature or its key: by the last name, or
# with its package where the last name alone could be anybody's.
DOCUMENTED: dict[str, tuple[str, ...]] = {
    ".go": ("tls.Config", "ssh.Config", "ssh.ClientConfig", "ssh.ServerConfig", "jose.SigningKey", "x509.Certificate", "x509.CertificateRequest",
            "x509.RevocationList", "packet.Config", "AppendCertsFromPEM", "CertificatePrivateKey"),    # the last: cert-manager's API
    "c": ("EVP_KEM_fetch", "EVP_SIGNATURE_fetch", "EVP_KEYMGMT_fetch", "EVP_KEYEXCH_fetch", "EVP_ASYM_CIPHER_fetch", "EVP_PKEY_CTX_new_from_name",
          "EVP_PKEY_Q_keygen", "OQS_KEM_new", "OQS_SIG_new"),                              # OpenSSL, liboqs
    "js": ("setProtectedHeader", "createSecureContext", "createServer", "createConnection", "generateKey", "importKey"),   # jose, node:tls, forge.tls, Web Crypto
    ".rs": ("Validation.new", "Header.new", "Preferred"),                              # jsonwebtoken, russh
    ".java": ("initialize",),                                                           # KeyPairGenerator
    ".kt": ("initialize",),
    ".py": ("AsyncClient", "ClientSession", "SSLContext"),
    ".php": ("openssl_pkey_new", "openssl_csr_new", "openssl_pkey_get_public", "openssl_pkey_get_private"),
}
# An option that says itself what is offered: PublicKeyCredentialCreationOptions (W3C Web Authentication).
_OPTIONS = frozenset(("pubKeyCredParams",))
_OFFERED = frozenset({*offers._SSH_CALLS, *offers._TLS_CALLS})
_JS = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts")
_TOOLS = ("openssl", "openssl_bin", "ssh-keygen", "ssh-keyscan", "keytool", "gpg", "certtool", "cosign", "cfssl", "certbot", "minisign", "easyrsa", "step", "dnssec-keygen",
          "new-selfsignedcertificate")
_SUBCOMMANDS = frozenset("""req x509 genrsa gendsa genpkey rsa dsa ec ecparam dsaparam dhparam pkey pkeyutl rsautl dgst ca cms smime s_client s_server speed ts -t -newkey
-genkey -genkeypair -genseckey -certreq -selfcert -keyalg --key-type --rsa-key-size --quick-gen-key --quick-generate-key --gen-key --full-generate-key --generate-key
--generate-privkey --sign --verify -y sign verify sign-blob verify-blob generate-key-pair gencert genkey certificate crypto build-ca gen-req -a -k certonly renew
-keyalgorithm --ecc --rsa -g""".split())
_DEFAULTED = frozenset(("generate-key-pair",))                         # cosign: "generate a key pair", always of ECDSA P-256
_SAYS = frozenset("die fail error warn skip abort echo printf log info".split())
_KEY_FILES = frozenset("""  .pem .key .crt .cer .der .pub .p12 .pfx .jks .jceks .csr .p8 .pk8 .p7b .p7c .p7s .crl .asc .gpg .keystore .bks .ppk .jwk .jwks .sig
.pgp .snk .cert .zone .age""".split()) | {""}


def _public(family: str) -> bool:
    return family.upper().startswith(_PUBLIC)


# -- a document of a declared kind ----------------------------------------------------------------

# What a document must hold to be of a kind whose reader is known: every one of the words, each a key (or the value of `kind`).
# The names are those of the products' own references.
KINDS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("Kubernetes", ("apiVersion", "kind")),
    ("CloudFormation", ("AWSTemplateFormatVersion",)),
    ("CloudFormation", ("Resources", "Type", "Properties")),
    ("AWS Private CA", ("KeyAlgorithm", "SigningAlgorithm", "Subject")),            # CertificateAuthorityConfiguration
    ("Azure Resource Manager", ("$schema", "contentVersion", "resources")),
    ("Keycloak realm", ("realm", "providerId", "subType")),                         # RealmRepresentation, ComponentExportRepresentation
    ("Pebble", ("pebble", "listenAddress")),
    ("Boulder key ceremony", ("ceremony-type", "key")),
    ("Envoy", ("static_resources", "listeners")),
    ("Envoy", ("tls_params",)),                                                     # CommonTlsContext
    ("Traefik", ("tls", "options")),
    ("cfssl request", ("CN", "key", "algo")),
    ("cfssl", ("signing", "profiles")),
    ("Docker Compose", ("services", "image")),
    ("GitHub workflow", ("on", "jobs")),
    ("Caddy", ("apps", "tls")),
    ("step-ca", ("authority", "provisioners")),
    ("Fabric", ("BCCSP", "Default")),
    ("Fabric CA", ("csr", "keyrequest")),                                            # fabric-ca-server-config.yaml
    ("python3-saml and php-saml", ("security", "signatureAlgorithm")),               # settings.json, advanced_settings.json
    ("Authelia", ("identity_providers", "oidc", "jwks")),                            # configuration.yml
)
_NAMED = (("appsettings", "ASP.NET Core configuration"), ("application", "Spring Boot configuration"), ("bootstrap", "Spring Boot configuration"))

# A key that says the algorithm by itself, in whatever file of settings: the products' configuration references.
_SETTINGS = (("mp.jwt.verify.publickey.algorithm", "MicroProfile JWT"), ("mp.jwt.decrypt.key.algorithm", "MicroProfile JWT"),
             ("smallrye.jwt.verify.algorithm", "SmallRye JWT"), ("smallrye.jwt.new-token.signature-algorithm", "SmallRye JWT"),
             ("allowed_signature_algorithms", "Elasticsearch JWT realm"))


def _named_setting(line: str) -> str:
    head = line.strip(" \t\r")
    head = head[:min((i for i in (head.find("="), head.find(":")) if i >= 0), default=0)].strip(" \t\"'")
    return next((product for key, product in _SETTINGS if head == key or head.endswith("." + key)), "")


def _keys(lines: list[str]) -> set[str]:
    """The words that stand as a key in a JSON or a YAML document."""
    out = set()
    for line in lines:
        for piece in line.split(",") if '"' in line else (line,):
            head, sign, _ = piece.partition(":")
            if sign and len(head) < 200:
                out.add(head.strip(" \t\r{[-\"'"))
    return out


def _document(path: str, lines: list[str], line: int, known: dict[tuple[str, int], str]) -> str:
    """The kind of the document the line is in, by what it declares, or the empty string."""
    name = path.rsplit("/", 1)[-1].lower()
    for start, kind in _NAMED:
        if name.startswith(start) and name[len(start):len(start) + 1] in (".", "-"):
            return kind
    first, last = line, line
    while first > 0 and not lines[first - 1].startswith("---"):
        first -= 1
    while last < len(lines) and not lines[last].startswith("---"):
        last += 1
    if (path, first) not in known:
        keys = _keys(lines[first:last])
        known[path, first] = next((kind for kind, needs in KINDS if all(w in keys for w in needs)), "")
    return known[path, first]


# -- a command ------------------------------------------------------------------------------------


def _file_word(word: str) -> bool:
    return "/" in word or "." in word.strip(".") or word.startswith("$")


def _command(text: str, family: str) -> str:
    """The tool and its subcommand in a statement of a shell, where the family stands in the command itself or nowhere."""
    for sign in "=\"'`(),;[]{}@":
        text = text.replace(sign, " ")
    words = text.replace("\\n", " ").replace("|", " | ").split()
    tool = ""
    said, named, apart = "", family.startswith("public-key"), False
    for w in words:
        low = _lowered(w)
        bare = low.rsplit("/", 1)[-1].removesuffix(".exe").strip("$\"'")
        if low in _SAYS:
            tool = ""                                                   # || die "openssl genrsa failed"
            apart = True
            continue
        if low in ("|", "&&"):
            apart = False
            continue
        if apart:
            continue
        if bare in _TOOLS:
            tool = bare
            continue
        if low in ("-newkey", "genrsa") and not tool:
            tool = "openssl"
        if tool and low in _SUBCOMMANDS and not said:
            said, named = f"{tool} {low}", named or low in _DEFAULTED
        if any(h >= 0 for h in _hits(w, low, 0, len(w), family)) and not _file_word(w):
            named = True
    return said if named else ""


def _of_command(p: _Places | None, path: str, ext: str, lines: list[str], line: int, family: str) -> str:
    name = path.rsplit("/", 1)[-1].lower()
    parts = name.removesuffix(".in").rsplit(".", 1)
    if len(parts) == 2 and parts[1] in tuple("12345678") or lines[line].lstrip(" \t").startswith(("\\f", ".B", ".I")):
        return ""                                                       # a page of a manual shows the command
    first = last = line
    while first > 0 and lines[first - 1].rstrip().endswith("\\") and line - first < 30:
        first -= 1
    while last + 1 < len(lines) and lines[last].rstrip().endswith("\\") and last - line < 30:
        last += 1
    if p is not None and ext in _LABEL_CODE:
        start, end = p.f.span(line)
        at = next((h for h in _hits(p.f.text, p.low, start, end, family) if h >= 0), start)
        string = p.f.string_at(at)
        opener = p.f.opener(string[0]) if string else -1
        if string and opener >= 0 and p.bare[opener] == "{" and p.block(opener) == "literal" and p.key(opener, string[0]):
            return ""                                                   # {"command": "ssh-keygen ..."}: a text that is shown
    return _command(" ".join(x.rstrip().removesuffix("\\") for x in lines[first:last + 1]), family)


# -- code -----------------------------------------------------------------------------------------


def _name(p: _Places, called: tuple[int, int]) -> str:
    return ".".join(p.segments(*called)[-2:])


def _known(p: _Places, name: str) -> bool:
    last, known = name.rsplit(".", 1)[-1], DOCUMENTED.get("js" if p.ext in _JS else "c" if p.ext in _CPP else p.ext, ())
    return last in _OFFERED or last in known or name in known


def _value_made(words: list[str]) -> bool:
    return not words or words[-1] in _VALUES and not set(words) & (_KEYED | {"signature", "jwt"}) or words[:1] == ["build"] and words[-1] == "token"


def _operates(p: _Places, called: tuple[int, int], opener: int) -> bool:
    """Whether the call signs, verifies, creates a key or a token, or negotiates, by its name or its library's documentation."""
    last = p.segments(*called)[-1]
    words = _words_of(last)
    if _known(p, _name(p, called)):
        return True
    if _value_made(words) or p.defines(called[0], called[1], opener):
        return False
    owner = [w for s in p.segments(*called)[-2:-1] for w in _words_of(s)]
    if words[0] in ("encode", "decode") and len(words) == 1 and set(owner) & _ENCODES:
        return False                                                    # BASE64.encode(...), json.decode(...)
    if words[0] in _WEAKER and not set(words + owner) & (_OF_WHAT | (_OPERATES - {"encode", "decode"})) and not _signs(words + owner):
        return False                                                    # parse_settings({...}), new Thing({...})
    if words[0] in _LOADS and set(words + owner) & _KEYS:
        return True                                                     # key.ImportFromPem(PEM), pem.Decode([]byte(PEM))
    does = p.does(*called)
    if does in ("compare", "log", "test", "free", "accessor", "cast"):
        return bool(set(words) & _OPERATES) and does in ("accessor", "cast") and words[0] in _OPERATES
    if does == "holder" or p.names_only(last):
        return False
    return does == "use" or bool(set(words) & _OPERATES) or _signs(words)


def _signs(words: list[str]) -> bool:
    return any(w.startswith("sign") and w != "signal" for w in words)     # Signable::new(...), signed_request(...)


def _verifies_nothing(p: _Places, opener: int) -> bool:
    """`options={"verify_signature": False}` or `verify=False` among the arguments."""
    text = p.f.text[opener:p.close(opener)].replace(" ", "").replace("'", '"')
    return any(x in text for x in ('"verify_signature":False', "verify_signature:false", '"verify_signature"=>false', "verify=False"))


def _binds_a_key(p: _Places, opener: int, made: str) -> bool:
    """`Config{algorithm: RS256, private_key: key}`, `signingKey{algorithm: RS256, key: key}`: a private key in a variable, or any key where the
    type says that it signs. `TaggedPublicKey{algorithm, key}` is a message."""
    signs = _signs(_words_of(made.rsplit(".", 1)[-1])) if made else False
    at = opener + 1
    for bare in p.pieces(opener):
        at = p.bare.index(bare, at)
        piece = p.f.text[at:at + len(bare)]                             # {"SIGNING_KEY": key}
        at += len(bare)
        n = min((i for i in (piece.find(":"), piece.find("=")) if i > 0), default=-1)
        name = piece[:n].strip(" \t\r\n\"'") if n > 0 else piece       # { algorithm, privateKey }
        value = piece[n + 1:].strip(" \t\r\n>&") if n > 0 else piece
        words = _words_of(name)
        if words[-1:] == ["key"] and (signs or set(words) & {"private", "priv", "signing", "secret"}) \
                and value[:1].isalpha() and value not in ("nil", "null", "None", "undefined", "true", "false"):
            return True
    return False


def _start(p: _Places, opener: int) -> int:
    """Where the literal of this bracket begins, with its type: `&tls.Config{`, `[]string{`."""
    at = p.before(opener)
    if p.bare[opener] != "{" or p.char(at) not in _WORD | {"]"} or not p.char(at) or p.word_before(opener) == "return":
        return opener
    start = p.chain(at)[0] if p.char(at) in _WORD else at + 1
    at = p.before(start)
    while p.char(at) in ("]", "*", "&") and p.char(at):
        start = p.f.opener(at) if p.char(at) == "]" else at
        at = p.before(start)
    return start


def _taken(p: _Places, a: int, b: int, depth: int = 0, member: str = "") -> tuple[str, int] | None:
    """The operation that takes the value written at [a, b), and where the value or the name that holds it stands in its brackets."""
    for _ in range(12):
        opener = p.f.opener(a)
        kind = p.bare[opener] if opener >= 0 else ""
        if kind == "(":
            called = p.callee(opener)
            if called is None and "=" in p.bare[p.statement(a):a]:
                break                                                   # var ( pub = "..." )
            if called is None:
                a, b = opener, p.close(opener) + 1
                continue
            last = p.segments(*called)[-1]
            if last in ("if", "while", "for", "switch", "return", "await", "typeof") or _verifies_nothing(p, opener):
                return None
            if _operates(p, called, opener):
                return _name(p, called), a
            does = p.does(*called)
            if member and does not in ("compare", "log", "test", "free") and not set(_words_of(last)[:1]) & _STORES and not p.defines(called[0], called[1], opener):
                return f"{_name(p, called)}, {member}", a
            if does not in ("holder", "contain") and not _value_made(_words_of(last)):
                return None
            a, b = called[0], p.close(opener) + 1
            if p.word_before(a) == "new":
                a = p.before(a) - 2
            continue
        if kind == "[" or kind == "{" and p.block(opener) == "literal":
            if kind == "[" and p.char(p.before(opener)) in _WORD and p.before(opener) == opener - 1 and p.char(opener - 1):
                return None                                             # table[ALG]
            key = p.key(opener, a)
            if key in _OPTIONS:
                return key, a
            if key and _flat(key) in _MEMBERS:
                member = _flat(key)
            start = _start(p, opener)
            made = _name(p, p.chain(p.before(opener))) if start < opener and p.char(p.before(opener)) in _WORD else ""
            if made and _known(p, made):
                return made, a
            if kind == "{" and key and _binds_a_key(p, opener, made):
                return f"{made.rsplit('.', 1)[-1] or 'object'} with its key", a
            a, b = start, p.close(opener) + 1
            if p.word_before(a) == "new":
                a = p.before(a) - 2
            continue
        break
    if depth > 2:
        return None
    head = p.bare[p.statement(a):a]
    if _split(head) == ["return"]:
        return _given_back(p, a, depth, member)
    at = len(head.rstrip(_SPACE)) - 1
    if at < 0 or head[at] != "=" or head[at - 1:at] in ("=", "!", "<", ">"):
        return None
    left = head[:at].rstrip(" \t:+|?")
    return _handed_on(p, a, left, depth, member)


def _given_back(p: _Places, a: int, depth: int, member: str) -> tuple[str, int] | None:
    """The operation of the same file that takes what the function around gives back: `verify(paramsFor(alg), key, ...)`."""
    kind, first, last = p.scope(a)
    if kind != "function":
        return None
    start = first if p.ext == ".py" else p.statement(first)
    opener = p.bare.find("(", start, last)
    if p.word_before(opener) == "func":                                 # func (s *Signer) name(
        opener = p.bare.find("(", p.close(opener) + 1, last)
    name = p.segments(*p.chain(p.before(opener)))[-1] if opener >= 0 and p.char(p.before(opener)) in _WORD else ""
    if len(name) < 2 or opener > first and p.ext != ".py":
        return None
    i, seen = p.bare.find(name), 0
    while i >= 0 and seen < 200:
        j = i + len(name)
        if (i == 0 or p.bare[i - 1] not in _WORD) and p.char(p.after(j)) == "(" and not start <= i < last:
            seen += 1
            if said := _taken(p, p.chain(i)[0], j, depth + 1, member):
                return said
        i = p.bare.find(name, j)
    return None


def _untyped(p: _Places, left: str, names: list[str]) -> list[str]:
    """`var pub string = ...` in Go: the name stands before its type."""
    return [w for w in names if w not in ("var", "const")][:1] if p.ext == ".go" and "," not in left else names


def _handed_on(p: _Places, a: int, left: str, depth: int, member: str, constant: bool = False) -> tuple[str, int] | None:
    """The operation of the same file that takes the variable the value is given to: `const options = {...}; sign(options)`,
    `settings.security[:signature_method] = RSA_SHA256; create_params(settings)`."""
    base = p.statement(a)
    if ":" in left and p.ext in (".py", ".rs", ".kt", ".swift", *_JS) and "[" not in left:
        left = left[:left.index(":")]                                   # const options: Options = {
    owner, held = "", left
    for i, c in enumerate(left):
        if c in ".[" and left[:i].strip(_SPACE) or left[i:i + 2] == "->":
            owner = left[:i]
            break
    names = _split(owner or held)
    if not names:
        return None
    if not owner:
        names = _untyped(p, held, names)
    name = names[-1].lstrip("$") if p.ext == ".php" and {"private", "protected", "public"} & set(names) else names[-1]     # $this->alg
    if {w for x in names for w in _words_of(x)} & _REFUSES:
        return None
    if owner and name in ("self", "this", "$this"):
        rest = _split(left[len(owner):])
        name = rest[0] if rest else ""
    elif not owner and not constant and ("const" in _split(left) and p.ext not in _JS or "final" in _split(left) and "static" in _split(left)):
        return None                                                       # a constant: its reader has a row of its own
    if not name:
        return None
    if owner and not member and set(_words_of(key := _split(left)[-1])) & _CHOSEN:
        member = key                                                    # settings.security[:signature_method] = ...
    scope = p.scope(a) if not owner or name not in ("self", "this") else ("", 0, len(p.bare))
    first, last = (scope[1], scope[2]) if scope[0] == "function" else (0, len(p.bare))
    if len(name) < 2 and scope[0] != "function":
        return None
    i, seen = p.bare.find(name, first, last), 0
    while i >= 0 and seen < 200:
        j = i + len(name)
        if (i == 0 or p.bare[i - 1] not in _WORD) and p.char(j) not in _WORD and not base <= i < a:
            seen += 1
            n = p.after(p.chain(i)[1])
            if p.char(n) != "=" or p.char(n + 1) in ("=", ">"):
                x, y = p.chain(i)
                if (p.char(p.after(y)) != "(" or p.segments(x, y)[-1] in _CONVERTS) and p.f.opener(x) >= 0 and (said := _taken(p, x, y, depth + 1, member)):
                    return said[0], x
        i = p.bare.find(name, j, last)
    return None


def _spots(p: _Places, start: int, end: int, row: dict[str, Any], family: str, moved: str) -> list[tuple[int, int]]:
    """Where the line names the algorithm, by its name, its key or its COSE number, or the constant that holds it."""
    if moved:
        at = p.bare.find(moved, start, end)
        while at >= 0 and (p.char(at - 1) in _WORD or p.char(at + len(moved)) in _WORD):
            at = p.bare.find(moved, at + 1, end)
        return [p.chain(at)] if at >= 0 else []
    out = []
    for h in _hits(p.f.text, p.low, start, end, family):
        if h >= 0 and not (p.f.code[h] in _SPACE and p.f.text[h] not in _SPACE):
            spot = p.f.string_at(h) or p.chain(h)
            if spot not in out:
                out.append(spot)
    description = str(row.get("description") or "")
    written = "-----BEGIN" if row.get("use_reason") == "key_material" else description.rpartition("(")[2].rstrip(")") if " COSE " in description else ""
    if not out and written and (at := p.f.text.find(written, start, end)) >= 0:
        out.append(p.f.string_at(at) or (at, at + len(written)))
    return out


def _is_constant(p: _Places, a: int) -> bool:
    """`const X = ...`, `static final String X = ...`, `#define X ...`, `X = ...` in capitals: the row stands at a name."""
    start = p.statement(a)
    k = p.bare.rfind("\n", 0, a) + 1
    while k > 1 and p.bare[k - 2] == "\\":
        k = p.bare.rfind("\n", 0, k - 1) + 1
    if p.bare[k:a].lstrip(" \t").startswith("#") and p.ext not in (".py", ".rb", ".sh", ".php"):
        return True
    words = _split(p.bare[start:a])
    return "const" in words and p.ext not in _JS or "final" in words and "static" in words


def _asserted(p: _Places, a: int) -> bool:
    head = p.bare[p.statement(a):a]
    return _split(head)[:1] in (["assert"], ["expect"]) or "==" in head or "!=" in head


def _fixture(p: _Places, spot: tuple[int, int], opener: int, called: tuple[int, int]) -> bool:
    """`read_certificate("invalid_rsa_private_key2")`: the text names a file or a record, not an algorithm."""
    words = _words_of(p.segments(*called)[-1])
    if p.f.string_at(spot[0]) is None or words[:1] not in (["read"], ["load"], ["get"], ["open"], ["fixture"]):
        return False
    said = [w for part in _split(p.f.text[spot[0] + 1:spot[1] - 1]) for w in _words_of(part)]
    return len(said) > 2 and bool(set(said) & {"key", "certificate", "cert", "private", "public"})


def _of_argument(p: _Places, spots: list[tuple[int, int]]) -> str:
    """What the call around says; `argument` where only the first reading saw it."""
    for spot in spots:
        opener = p.f.opener(spot[0])
        called = p.callee(opener) if opener >= 0 and p.bare[opener] == "(" else None
        if called is None:
            return "argument"
        words = _words_of(p.segments(*called)[-1])
        if p.f.string_at(spot[0]) and "<" in p.f.text[spot[0]:spot[1]]:
            continue                                                    # fromString('<EncryptionMethod Algorithm="...">'): a document
        if _verifies_nothing(p, opener) or _fixture(p, spot, opener, called) or "hash" in words and not set(words) & _KEYED:
            continue
        return _name(p, called)
    return "" if spots else "argument"


def _of_code(p: _Places, row: dict[str, Any], line: int, family: str) -> str:
    reason = row.get("use_reason")
    start, end = p.f.span(line)
    moved = _moved(row)
    spots = _spots(p, start, end, row, family, moved)
    if reason == "argument_of_an_operation":
        return _of_argument(p, spots)
    if reason == "callback":
        return "" if any(p.word_before(p.f.opener(a)) == "typeof" for a, _ in spots) else "callback"
    if moved:
        return next((said[0] for a, b in spots if (said := _taken(p, a, b))), "")
    if reason == "offered":
        return "" if any(_is_constant(p, a) for a, _ in spots) else "offered"
    for a, b in spots:
        if _of_saml(p, a):
            return "python3-saml and php-saml"
        if _asserted(p, a):
            continue
        n = p.after(b)
        if p.char(n) == "{" and p.block(n) == "literal" and _binds_a_key(p, n, p.segments(a, b)[-1]):
            return "object with its key"                                # Algorithm::RS256 { private_key, public_key }
        if reason == "constant_of_an_operation" and "=" in p.bare[p.statement(a):a] and p.f.opener(a) == p.f.opener(p.statement(a)) and "." not in (left := _left(p, a)) and "[" not in left and "->" not in left:
            continue                                                    # kp = context.ES256: another name for it
        if said := _taken(p, a, b):
            return said[0]
    return ""


def _left(p: _Places, a: int) -> str:
    return p.bare[p.statement(a):a].partition("=")[0]


def _elsewhere(p: _Places, row: dict[str, Any], line: int, family: str) -> tuple[int, str, str] | None:
    """(the line, from 0, that hands a constant or a variable to an operation, its name, the operation)."""
    start, end = p.f.span(line)
    for a, b in _spots(p, start, end, row, family, ""):
        while (opener := p.f.opener(a)) >= 0 and "=" not in p.bare[p.statement(a):a] and (p.bare[opener] == "[" or p.bare[opener] == "(" and p.callee(opener) is None):
            a = _start(p, opener)                                       # X = ["ssh-rsa", ...], x = (A if y else B)
        left = _left(p, a).rstrip(" \t:+|?")
        names = _split(left.partition(":")[0] if p.ext in (".py", ".rs", ".kt", ".swift", *_JS) else left)
        names = _untyped(p, left, names)
        if not names or "." in left or "->" in left or "=" not in p.bare[p.statement(a):a]:
            continue
        if (said := _handed_on(p, a, left, 1, "", True)) and (there := p.f.line_of(said[1])) != line:
            return there, names[-1], said[0]
    return None


def _operation_of(p: _Places, row: dict[str, Any], line: int, family: str, where: offers.Where) -> tuple[str, int, str, str] | None:
    """Where the operation stands that a row at a constant or at a key belongs to: (file, line from 0, name, operation)."""
    path = row["path"]
    if row["use_reason"] not in ("offered", "constant_of_an_operation", "key_material") or not row.get("algorithm"):
        return None
    if row["use_reason"] != "offered" and (found := _elsewhere(p, row, line, family)):
        return path, *found
    file, there, name = where.get((path, line + 1, family), (path, line, ""))
    return (file, there, name, "offered") if name and (file, there) != (path, line) else None


# -- a declaration, a refused call, a value that is built (W23) -------------------------------------

_STUBS = (".d.ts", ".d.mts", ".d.cts", ".pyi")                            # files that hold declarations and nothing else
# A test's words for "this call must raise": pytest, unittest, JUnit, kotlin.test's JUnit twin, XCTest; xUnit, NUnit and MSTest stand behind `Assert`.
_RAISES = frozenset("raises assertRaises assertRaisesRegex assertThrows assertThrowsExactly XCTAssertThrowsError".split())
_THROWS = frozenset("Throws ThrowsAsync ThrowsAny ThrowsAnyAsync ThrowsException ThrowsExceptionAsync ThrowsExactly ThrowsExactlyAsync Catch CatchAsync".split())
_VERIFIES = frozenset("verify verifies verified verifier verification validate decode check authenticate decrypt unwrap decapsulate open is".split())
# Words of an error that is raised before anything is computed.
_OF_THE_KEY = frozenset("key keys algorithm algorithms alg argument arguments unsupported supported type parameter parameters".split())
_MAKES = frozenset("generate gen create load import from new".split())
# Documented as values, by library: frost_core `SigningPackage` (what the coordinator sends to the signers).
_BUILDS = (("SigningPackage", "new"),)
_REGISTERS = frozenset(("criterion_group", "criterion_main"))             # criterion: a list of functions that run later
_SAMPLES = frozenset("""test tests testing testdata example examples sample samples demo demos template templates fixture fixtures mock mocks
benchmark benchmarks bench benches spec specs doc docs""".split())
_CONFIGURES = frozenset("config configuration configs conf settings application appsettings secret secrets credential credentials env environment".split())


def _in_macro(p: _Places, a: int) -> bool:
    k = p.bare.rfind("\n", 0, a) + 1
    while k > 1 and p.bare[k - 2] == "\\":
        k = p.bare.rfind("\n", 0, k - 1) + 1
    return p.bare[k:a].lstrip(" \t").startswith("#")


def _given(p: _Places, opener: int) -> bool:
    """Whether the brackets of a C++ declaration hold values: `Signer s(key, 3);` makes an object."""
    pieces = p.pieces(opener)
    if pieces in ([""], ["void"]):
        return False
    for piece in pieces:
        if piece[:1] in ('"', "'", "&", "-", "!") or piece[:1].isdigit() or "(" in piece and not any(x in piece for x in ("(*", "(^", "(&", "<", "__attribute__")):
            return True
    return not any(len(_split(x)) > 1 or "*" in x or "&" in x for x in pieces)


def _ends_there(p: _Places, n: int) -> bool:
    """From behind the parameters: whether a `;` comes before a body or a value."""
    for _ in range(40):
        c = p.char(n)
        if c == ";" or not c:
            return c == ";"
        if c in "([":
            n = p.after(p.close(n) + 1)
        elif c in _WORD:
            while p.char(n) in _WORD and p.char(n):
                n += 1
            n = p.after(n)
        elif c == "=":
            n = p.after(n + 1)
            if not (p.char(n) == "0" or p.bare[n:n + 7] == "default" or p.bare[n:n + 6] == "delete"):
                return False
        elif c in "-<>&*:.!?,+" and p.ext in (".rs", ".php") or p.bare[n:n + 2] == "->":
            n = p.after(n + (2 if p.bare[n:n + 2] == "->" else 1))
        else:
            return False
    return False


def _declares(p: _Places, a: int) -> bool:
    """Whether the word at `a` stands in a function's declaration without a body: its name or its parameters."""
    if p.path.lower().endswith(_STUBS):
        return True
    n = p.after(p.chain(a)[1])
    outer = n if p.char(n) == "(" and p.f.string_at(a) is None else -1
    around = p.f.opener(a)
    while around >= 0 and p.bare[around] in "([":
        if p.bare[around] == "(":
            outer = around
        around = p.f.opener(around)
    called = p.callee(outer) if outer >= 0 else None
    if called is None:
        return False
    start, behind = called[0], p.after(p.close(outer) + 1)
    before = p.word_before(start)
    head = _split(p.bare[p.statement(start):start])
    holder = p.first_word(p.statement(around)) if around >= 0 else ""
    if p.ext in _CPP | {".java", ".cs"}:
        c = p.char(p.before(start))
        if not c or c not in _WORD | {"*", "&", ">", "]"} or before in _NOT_TYPE | _CONTROL or before.isdigit() or p.bare[max(0, p.before(start) - 1):p.before(start) + 1] in ("=>", "->") \
                or p.in_function(start) or p.ext in _CPP and (_in_macro(p, start) or _given(p, outer)):
            return False
        return _ends_there(p, behind)
    if p.ext in (".rs", ".php"):
        return before in _FUNCTION_WORD and _ends_there(p, behind)
    if p.ext in _JS:
        return holder == "interface" or bool({"abstract", "declare"} & set(head))
    if p.ext == ".go":
        return around >= 0 and p.word_before(around) == "interface"
    if p.ext == ".swift":
        return holder == "protocol"
    if p.ext in (".kt", ".kts") and before in _FUNCTION_WORD:
        end = p.bare.find("\n", behind - 1)
        rest = p.bare[p.close(outer) + 1:end if end >= 0 else len(p.bare)]
        return (holder == "interface" or bool({"abstract", "external"} & set(head))) and "{" not in rest and "=" not in rest
    if p.ext == ".py" and before == "def":
        colon = p.bare.find(":", p.close(outer))
        return colon >= 0 and p.bare[p.after(colon + 1):p.after(colon + 1) + 3] == "..."
    return False


def _last_statement(p: _Places, opener: int) -> int:
    """Where the last statement of the block begins, or -1."""
    last = p.before(p.close(opener))
    while last > opener and p.bare[last] == ";":
        last = p.before(last)
    if last > opener and p.bare[last] in ")]}":
        last = p.f.opener(last)
    return p.statement(last) if last > opener else -1


def _alone(p: _Places, opener: int) -> bool:
    """Whether the block holds one statement."""
    return _last_statement(p, opener) == p.after(opener + 1)


def _with_raises(p: _Places, a: int) -> str | None:
    """`with pytest.raises(X):` over this statement alone, in Python: the text of what is expected."""
    f = p.f
    n = f.line_of(p.statement(a))
    depth, up = p._indent(n), n - 1
    while up >= 0 and (p._indent(up) is None or f.opener(f.span(up)[0]) >= 0):
        up -= 1
    if up < 0 or not depth or p._indent(up) >= depth:
        return None
    start, _ = f.span(up)
    start += p._indent(up)
    opener = p.bare.find("(", start, f.span(up)[1])
    called = p.callee(opener) if opener >= 0 else None
    if p.first_word(start) != "with" or called is None or p.segments(*called)[-1] not in _RAISES:
        return None
    down = n + 1
    while down < len(f.starts) and (p._indent(down) is None or f.opener(f.span(down)[0]) >= 0):
        down += 1
    return f.text[opener:p.close(opener)] if down >= len(f.starts) or p._indent(down) < depth else None


def _panics(p: _Places, a: int) -> str | None:
    """`#[should_panic]` over the function, where the statement is its last one."""
    kind, first, last = p.scope(a)
    if p.ext != ".rs" or kind != "function":
        return None
    head = p.f.text[p.statement(first):first]
    return head[head.find("should_panic"):] if "should_panic" in head and _last_statement(p, first) == p.statement(a) else None


def _expected(p: _Places, called: tuple[int, int], opener: int, a: int) -> str | None:
    """What this call expects to be raised by the value written at `a` in its brackets, or None where it expects nothing."""
    names = p.segments(*called)
    if p.ext in _JS:
        if names[-1] != "expect":
            return None
        n = p.after(p.close(opener) + 1)
        said = p.chain(n + 1) if p.char(n) == "." else (n, n)
        words = p.segments(*said)
        if "not" in words or not (words[0] == "rejects" or words[-1].startswith("toThrow")):
            return None
        n = p.after(said[1])
        return p.f.text[n:p.close(n)] if p.char(n) == "(" else ""
    if names[-1] not in _RAISES and not (p.ext == ".cs" and names[-1] in _THROWS and names[-2:-1] == ["Assert"]):
        return None
    if names[-1] == "XCTAssertThrowsError":
        return ""
    comma = p.bare.find(",", opener, a)
    return p.f.text[called[1]:opener] + (p.f.text[opener:comma] if comma >= 0 else "")


def _refused(p: _Places, a: int, b: int) -> bool:
    """Whether the call around the word is the one that the test expects to be refused: nothing else stands in what it watches, and a
    call among the arguments, which runs, is not meant."""
    own = p.char(p.after(b)) == "(" and p.f.string_at(a) is None
    calls = [p.after(b)] if own else []
    names = [p.segments(a, b)[-1]] if p.f.string_at(a) is None else []
    runs = own and _operates(p, (a, b), p.after(b))
    i, crossed, said = a, 0, None
    for _ in range(16):
        opener = p.f.opener(i)
        if opener < 0:
            break
        kind = p.bare[opener]
        if kind == "(" and (called := p.callee(opener)):
            if (said := _expected(p, called, opener, i)) is not None:
                break
            crossed += 1
            calls.append(opener)
            names.append(p.segments(*called)[-1])
            i = called[0]
        elif kind == "{" and p.block(opener) != "literal":
            if p.scope(a)[0] == "function" and p.scope(a)[1] == opener and p.ext == ".rs":
                break
            if not _alone(p, opener):
                return False
            i = opener
        else:
            i = opener
    if said is None:
        said = _with_raises(p, i) if p.ext == ".py" else _panics(p, a)
    if said is None or crossed > 1 or crossed and runs:
        return False
    if calls:
        last = calls[-1]
        n = p.after(p.close(last) + 1)
        if p.char(n) == "." and set(_words_of(names[-1])) & _MAKES:
            follows = p.segments(*p.chain(n + 1))[-1]
            if follows not in ("unwrap", "expect"):
                return False                                            # RSA.generate(1024).sign(data): the key was made
        while p.char(n) == ".":                                         # XMLVerifier().verify(...)
            to = p.chain(n + 1)
            if p.segments(*to)[-1] not in ("unwrap", "expect"):         # Rust's `unwrap()` opens a result, no wrapped key
                names.append(p.segments(*to)[-1])
            n = p.after(to[1])
            if p.char(n) != "(":
                break
            n = p.after(p.close(n) + 1)
    expected = {w for part in _split(said) for w in _words_of(part)}
    return not {w for x in names for w in _words_of(x)} & _VERIFIES or bool(expected & _OF_THE_KEY)


def _only_built(p: _Places, a: int, b: int) -> bool:
    """A structure or a value by its library's documentation: asn1tools `encode("PublicKeyInfo", {...})`, `SigningPackage::new(...)`."""
    if p.ext == ".rs":
        if tuple(p.segments(a, b)[-2:]) in _BUILDS and p.char(p.after(b)) == "(":
            return True
        opener = p.f.opener(a)
        called = p.callee(opener) if opener >= 0 and p.bare[opener] == "(" else None
        return called is not None and p.segments(*called)[-1] in _REGISTERS
    if p.ext != ".py" or "asn1tools" not in p.f.code:
        return False
    opener = p.f.opener(a)
    while opener >= 0 and (p.bare[opener] != "(" or (called := p.callee(opener)) is None or p.segments(*called)[-1] == "len"):   # a tuple, a length
        opener = p.f.opener(opener)
    called = p.callee(opener) if opener >= 0 else None
    if called is None or p.segments(*called)[-1] != "encode":
        return False
    first = p.f.string_at(p.after(opener + 1))
    n = p.after(first[1]) if first else -1
    return first is not None and p.char(n) == "," and p.char(p.after(n + 1)) == "{"


def _of_saml(p: _Places, a: int) -> bool:
    """`'security' => ['signatureAlgorithm' => ...]`: the settings of php-saml and python3-saml, as an array or a dictionary."""
    opener = p.f.opener(a)
    if p.ext not in (".php", ".py") or opener < 0 or p.key(opener, a) != "signatureAlgorithm":
        return False
    start = p.callee(opener)[0] if p.bare[opener] == "(" and p.callee(opener) else opener
    around = p.f.opener(start)
    return around >= 0 and p.key(around, start) == "security"


def _no_use(p: _Places, row: dict[str, Any], line: int, family: str) -> tuple[str, str] | None:
    """(label, reason) where every place of the line that gives the row its name is a declaration, refused or only built."""
    if row.get("use_reason") == "key_material":
        return None
    start, end = p.f.span(line)
    spots = _spots(p, start, end, row, family, _moved(row))
    if not spots:                                                       # mbedtls_pk_sign( ...: no family in the name
        opener = p.bare.find("(", start, end)
        called = p.callee(opener) if opener >= 0 else None
        spots = [called] if called else []
    if not spots:
        return None
    if all(_declares(p, a) for a, _ in spots):
        return "mention", "declaration"
    if all(_refused(p, a, b) for a, b in spots):
        return "not_established", REFUSED
    return ("not_established", BUILT) if all(_only_built(p, a, b) for a, b in spots) else None


def _moved(row: dict[str, Any]) -> str:
    """The constant, the variable or the macro the row was read through."""
    description = str(row.get("description") or "")
    return next((x.split(" ")[0] for way in ("constant", "variable", "macro") if (x := description.partition(f"; read through the {way} ")[2])), "")


def _deployed(category: str, row: dict[str, Any], text: str, ext: str, kind: str) -> str:
    """A private key outside of tests, examples and templates is in use where its file is: a program or its configuration, a Secret. A
    document that is neither of a declared kind nor named as a configuration is data."""
    if row.get("use_reason") != "key_material" or headline.is_test(row) or category != "embedded_keys" and "PRIVATE KEY-----" not in text:
        return ""
    words = {w for part in _split(str(row["path"])) for w in _words_of(part)}
    return "" if words & _SAMPLES or ext in _JSONISH and not (kind or words & _CONFIGURES) else "private key in a deployed file"


def _names_schnorr(p: _Places, row: dict[str, Any], line: int, family: str, schnorr: set[tuple[Any, Any]]) -> bool:
    """`secp256k1.schnorr.verify(...)`: the call names the scheme, and the line has its row."""
    if family != "ECDSA" or (row["path"], row["line"]) not in schnorr:
        return False
    spots = _spots(p, *p.f.span(line), row, family, "")
    return bool(spots) and all(p.f.string_at(a) is None and "schnorr" in p.segments(a, b) for a, b in spots)


def _key_file(ext: str, lines: list[str]) -> bool:
    first = next((x.strip() for x in lines if x.strip()), "")
    return ext in _KEY_FILES or first.startswith(("-----BEGIN", "ssh-", "ecdsa-sha2-", "sk-ssh-"))


def shown(p: _Places | None, path: str, ext: str, lines: list[str], line: int, row: dict[str, Any], family: str, known: dict[tuple[str, int], str]) -> str:
    """The operation, the command or the kind of the document that shows the use, or the empty string."""
    reason = row.get("use_reason")
    if reason == "key_material":
        if _key_file(ext, lines):
            return "key file"
        spots = _spots(p, *p.f.span(line), row, family, "") if p is not None else []
        return next((said[0] for a, b in spots if (said := _taken(p, a, b)) and p.f.line_of(said[1]) == p.f.line_of(a)), "") if p is not None else ""
    if reason == "command":
        return _dotnet(ext, lines[line], family) or _of_command(p, path, ext, lines, line, family)
    if reason == "setting" and (p is None or ext == ".json"):
        if ext not in _JSONISH:
            return "" if ext in (".t", ".pl", ".pm") and lines[line].split()[:1] == ["my"] else "directive"
        return _named_setting(lines[line]) or _document(path, lines, line, known)
    return _of_code(p, row, line, family) if p is not None else ""


# What a rule read in the grammar of one product: the place says nothing more.
_READ = ("AWS ELB TLS policy ", "OPC UA SecurityPolicy ", "Hyperledger Fabric BCCSP ", "FortiOS ", "named by an age recipient", "WireGuard [")


def _dotnet(ext: str, line: str, family: str) -> str:
    return "a call of .NET" if ext in (".ps1", ".psm1") and _calls_dotnet(line, family) == "command" else ""


def _same_place(evidence: dict[str, list[dict[str, Any]]], path: str, line: int) -> str:
    """What shows the use of the first public-key row of the source at this place."""
    return next((r["use_shown_by"] for r in evidence.get("source_code") or () if r.get("path") == path and r.get("line") == line + 1
                 and r.get("use") == "use" and r.get("use_shown_by")), "")


def label(evidence: dict[str, list[dict[str, Any]]], counts: dict[str, Any], lines_of: Callable[[str], list[str] | None], where: offers.Where) -> None:
    """`use_shown_by` on the rows asked here that stay a use; the others are lowered, a constant with `used_at` where its use
    stands, and `use_counts` is counted again."""
    files: dict[str, _Places | None] = {}
    known: dict[tuple[str, int], str] = {}
    changed = False
    schnorr = {(r.get("path"), r.get("line")) for r in evidence.get("source_code") or () if r.get("algorithm") == "Schnorr" and r.get("use") == "use"}
    moves: list[tuple[str, dict[str, Any], tuple[str, int, str, str], str]] = []
    for category in ("source_code", "iac", *sorted(_GROUPS), "embedded_keys"):
        for row in evidence.get(category) or ():
            family = str(row.get("algorithm") or row.get("family") or row.get("key_algorithm") or "")
            if row.get("use") != "use" or not _public(family) or not isinstance(row.get("line"), int):
                continue
            path, line, seen = row["path"], row["line"] - 1, row.get("use_reason") in _SEEN
            ext = pathname.suffix(path).lower()
            lines = lines_of(path)
            if seen and (ext not in _LABEL_CODE or ext == ".json"):
                continue
            readable = lines is not None and 0 <= line < len(lines) and len(lines[line]) <= _LONGEST_LINE
            if readable and path not in files:
                files[path] = _Places("\n".join(lines), ext, path) if ext in _LABEL_CODE and ext != ".json" else None
            p = files.get(path)
            if readable and p is not None and (less := ("mention", "wrong_family") if category == "source_code" and _names_schnorr(p, row, line, family, schnorr)
                                               else _no_use(p, row, line, family)):
                row["use"], row["use_reason"] = less
                changed = True
                continue
            if seen:
                continue
            if lines is None or not 0 <= line < len(lines) or len(lines[line]) > _LONGEST_LINE:
                said = "not read again"
            elif row.get("ike_group") or any(x in str(row.get("description") or "") for x in _READ) or "/UA/SecurityPolicy#" in lines[line]:
                said = "rule of the product"
            else:
                said = shown(p, path, ext, lines, line, row, family, known)
            if said:
                row["use_shown_by"] = said
            elif p is not None and (there := _operation_of(p, row, line, family, where)):
                moves.append((category, row, there, (lines_of(there[0]) or [""] * (there[1] + 1))[there[1]].strip()[:200]))
                row["use"], row["use_reason"] = "mention", "constant"
                changed = True
            elif category in _GROUPS and (said := _same_place(evidence, path, line)):
                row["use_shown_by"] = said                              # the same setting, in the list of the groups
            elif said := _deployed(category, row, lines[line], ext, _document(path, lines, line, known) if ext in _JSONISH else ""):
                row["use_shown_by"] = said
            else:
                row["use"], row["use_reason"] = "not_established", REASON
                changed = True
    for category, row, (path, there, name, said), text in moves:
        narrowed._to_its_use(evidence, category, row, there, name, text, path)
        for r in evidence[category]:
            if r.get("path") == path and r.get("line") == there + 1 and r.get("algorithm") == row["algorithm"] and r.get("use") == "use":
                r.setdefault("use_shown_by", said)
    if changed:
        _count(evidence, counts)

"""hashlib.sha256() and AES in a docstring are no use."""
import hashlib, hmac
import hashlib as hl
from hashlib import sha512 as fast, blake2b
import secrets, os
import bcrypt, argon2, blake3
import scrypt as sc
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, hmac as chmac, cmac, poly1305
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.asymmetric import padding
from Crypto.Cipher import AES, DES3, ChaCha20_Poly1305 as CCP
from Crypto.Hash import SHA3_256, HMAC, CMAC, SHA256
from Crypto.Protocol.KDF import PBKDF2, HKDF as CHKDF
from Crypto.Random import get_random_bytes
from nacl.secret import SecretBox
import nacl.pwhash, nacl.hash, nacl.utils
from passlib.hash import bcrypt as pb, pbkdf2_sha256
from passlib.context import CryptContext
from argon2 import PasswordHasher

ALGO = "sha384"
KIND: str = "sha1"
KIND = input()
a = hashlib.md5(b"x").hexdigest()  #~ MD5
b = hl.sha256(b"x", usedforsecurity=False)  #~ SHA-256;role=not security
c = fast(b"x")  #~ SHA-512
d = blake2b(b"x")  #~ BLAKE2b
e = hashlib.new("sha3_256")  #~ SHA3-256
f = hashlib.new(ALGO)  #~ SHA-384
g = hashlib.new(KIND)  #~ hash
h = hashlib.new(name="ripemd160")  #~ RIPEMD-160
i = hashlib.pbkdf2_hmac("sha256", p, s, 9)  #~ PBKDF2;digest=SHA-256
j = hashlib.scrypt(p, salt=s, n=2, r=8, p=1)  #~ scrypt
k = hmac.new(key, msg, hashlib.sha256)  #~ HMAC;digest=SHA-256
l = hmac.new(key, msg, "sha512").digest()  #~ HMAC;digest=SHA-512
m = hmac.new(key, hashlib.sha1(x).digest(), algo)  #~ HMAC,SHA1
n = f"{hashlib.sha224(x).hexdigest()}"  #~ SHA-224
o = secrets.token_bytes(16)  #~ CSPRNG
q = os.urandom(16)  #~ CSPRNG
r = get_random_bytes(16)  #~ CSPRNG
t = nacl.utils.random(24)  #~ CSPRNG
u = Cipher(algorithms.AES(key), modes.CBC(iv))  #~ AES;mode=cbc
v = Cipher(algorithms.AES256(key), modes.GCM(iv))  #~ AES;mode=gcm;bits=256
w = Cipher(algorithms.ChaCha20(key, nonce), mode=None)  #~ ChaCha20
x = AESGCM(key).encrypt(n, d, None)  #~ AES;mode=gcm
y = AESGCM.generate_key(bit_length=256)  #~ AES;mode=gcm;bits=256
z = ChaCha20Poly1305(key)  #~ ChaCha20-Poly1305
aa = HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=b"")  #~ HKDF;digest=SHA-256
ab = PBKDF2HMAC(algorithm=hashes.SHA512(), length=32, salt=s, iterations=9)  #~ PBKDF2;digest=SHA-512
ac = Scrypt(salt=s, length=32, n=2, r=8, p=1)  #~ scrypt
ad = Argon2id(salt=s, length=32, iterations=1, lanes=4, memory_cost=64)  #~ Argon2
ae = chmac.HMAC(key, hashes.SHA384())  #~ HMAC;digest=SHA-384
af = cmac.CMAC(algorithms.TripleDES(key))  #~ CMAC,3DES
ag = poly1305.Poly1305.generate_tag(key, b"")  #~ Poly1305
ah = private.sign(data, padding.PKCS1v15(), hashes.SHA256())  #~ SHA-256;role=signature
ai = AES.new(key, AES.MODE_CTR, nonce=n)  #~ AES;mode=ctr
aj = DES3.new(key, DES3.MODE_CBC)  #~ 3DES
ak = CCP.new(key=key)  #~ ChaCha20-Poly1305
al = SHA3_256.new(b"x")  #~ SHA3-256
am = HMAC.new(key, digestmod=SHA256)  #~ HMAC;digest=SHA-256
an = CMAC.new(key, ciphermod=AES)  #~ CMAC
ao = PBKDF2(p, s, 32, count=9, hmac_hash_module=SHA256)  #~ PBKDF2;digest=SHA-256
ap = CHKDF(key, 32, s, SHA256)  #~ HKDF;digest=SHA-256
aq = SecretBox(key)  #~ XSalsa20-Poly1305
ar = nacl.pwhash.argon2id.str(p)  #~ Argon2
at = nacl.hash.sha512(b"x")  #~ SHA-512
au = bcrypt.hashpw(p, bcrypt.gensalt())  #~ bcrypt;role=password storage
av = pb.hash(p)  #~ bcrypt
aw = pbkdf2_sha256.verify(p, h)  #~ PBKDF2;digest=SHA-256;role=password storage
ax = CryptContext(schemes=["bcrypt"], deprecated="auto")  #~ bcrypt
ay = PasswordHasher().hash(p)  #~ Argon2;role=password storage
az = sc.hash(p, s)  #~ scrypt
ba = blake3.blake3(b"x")  #~ BLAKE3
bb = Fernet(key)  #~ Fernet
bc = {"sha256": hashlib.sha256}  #~ SHA-256
bf = lambda x: hashlib.md5(x)  #~ MD5
# hashlib.md5(b"x")
log.info("computed hashlib.md5() of %s", name)
size = hashlib.sha256().digest_size
if digest_type is hashlib.sha256 or kind == hashes.SHA256:
    pass
def check(x: hashes.SHA256, y: "AES") -> hashes.SHA1:
    return isinstance(x, (hashes.SHA256))
NAMES = {"sha256": "SHA-256", "aes": "AES"}
bd = other.sha256(b"x")
be = self.hashlib.md5(b"x")

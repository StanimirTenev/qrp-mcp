package app

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/rc4"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	s512 "crypto/sha512"
	"example.org/own/sha3x"

	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/blake2b"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/nacl/secretbox"
	"golang.org/x/crypto/pbkdf2"
	"golang.org/x/crypto/scrypt"
	"golang.org/x/crypto/sha3"
)

// md5.Sum(nil) in a comment
var table = map[string]func() hash.Hash{
	"sha256": sha256.New, //~ SHA-256
}
var names = map[crypto.Hash]string{
	crypto.SHA256: "sha256",
}
var list = []crypto.Hash{crypto.SHA384}

func f(key []byte, h crypto.Hash) {
	a := md5.Sum(b)                      //~ MD5
	c := sha1.New()                      //~ SHA1
	d := s512.Sum384(b)                  //~ SHA-384
	e := sha3.New256()                   //~ SHA3-256
	g := sha3.NewLegacyKeccak256()       //~ Keccak
	i, _ := blake2b.New256(nil)          //~ BLAKE2b
	j := hmac.New(sha256.New, key)       //~ HMAC;digest=SHA-256
	k := hmac.New(h.New, key)            //~ HMAC
	block, err := aes.NewCipher(key)     //~ AES
	l, _ := cipher.NewGCM(block)         //~ AES;mode=gcm
	m := cipher.NewCBCEncrypter(blk, iv) //~ block cipher;mode=cbc
	n := cipher.NewCTR(block, iv)        //~ AES;mode=ctr
	o, _ := des.NewTripleDESCipher(key)  //~ 3DES
	p, _ := rc4.NewCipher(key)           //~ RC4
	q, _ := chacha20poly1305.NewX(key)   //~ ChaCha20-Poly1305
	r := secretbox.Seal(nil, m, &n, &k)  //~ XSalsa20-Poly1305
	s := pbkdf2.Key(p, s, 4096, 32, sha1.New)     //~ PBKDF2;digest=SHA1
	t, _ := hkdf.Key(s512.New, key, nil, "x", 32) //~ HKDF;digest=SHA-512
	u, _ := scrypt.Key(p, s, 32768, 8, 1, 32)     //~ scrypt
	v := argon2.IDKey(p, s, 1, 64*1024, 4, 32)    //~ Argon2
	w, _ := bcrypt.GenerateFromPassword(p, bcrypt.DefaultCost) //~ bcrypt;role=password storage
	x, _ := rand.Read(key)               //~ CSPRNG
	y, _ := rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, d) //~ CSPRNG,SHA-256;role=signature
	z := rsa.PSSOptions{Hash: crypto.SHA512} //~ SHA-512
	alg := crypto.SHA384 //~ SHA-384
	if h == crypto.SHA256 {
	}
	switch h {
	case crypto.SHA256, crypto.SHA384:
	}
	log.Printf("sha256.New() of %s", sha256.Size)
	sha3x.New256()
	hmac.Equal(a, b)
}

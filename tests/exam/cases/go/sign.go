package seal

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
)

func Stamp(k *ecdsa.PrivateKey, sum []byte) ([]byte, error) {
	return ecdsa.SignASN1(rand.Reader, k, sum)
}

func Approve(k ed25519.PrivateKey, body []byte) []byte {
	return ed25519.Sign(k, body)
}

func Seal(k *rsa.PrivateKey, sum []byte) ([]byte, error) {
	return rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA256, sum)
}

func Wrap(p *rsa.PublicKey, secret []byte) ([]byte, error) {
	return rsa.EncryptOAEP(sha256.New(), rand.Reader, p, secret, nil)
}

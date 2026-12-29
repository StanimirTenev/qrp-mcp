package link

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
)

func Classical() (*ecdh.PrivateKey, error) {
	return ecdh.X25519().GenerateKey(rand.Reader)
}

func PostQuantum() (*mlkem.DecapsulationKey768, error) {
	return mlkem.GenerateKey768()
}

package shop

// RSA is not used here any more.
import "crypto/sha256"

const Parsable = "a row that can be parsed"

func Digest(body []byte) [32]byte {
	return sha256.Sum256(body)
}

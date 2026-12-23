#!/bin/sh
export GODEBUG=tlsmlkem=0,x509sha1=1
GOFIPS140=v1.0.0 go build ./...
JWT_ALGORITHM=${SIGNING_ALG:-ES256}
openssl ts -query -data file.txt -sha512 -cert -out req.tsq
openssl ts -query -data file.txt -no_nonce -out req2.tsq
openssl genrsa -out keys/release.pem 3072
openssl dgst -sha256 -sign keys/release.pem -out sig.bin artifact.tar
openssl dgst -sha256 -sign keys/missing.pem -out sig2.bin artifact.tar
openssl dgst -sha256 -sign "$SIGNING_KEY" -out sig3.bin artifact.tar
cosign sign --key awskms:///alias/release image:tag
ssh-keygen -t ed25519 -N "" \
  -f id_sign
ssh-keygen -Y sign -f id_sign -n file artifact.tar
gpg --quick-generate-key "Release Bot <r@x>" rsa4096 sign never
gpg -u "Release Bot <r@x>" --detach-sign artifact.tar
binman sign -a sha256,rsa4096 -k keys/fit.key
tpm2_sign -c key.ctx -g sha256 -s ecdsa -o sig.bin msg
openssl pkeyutl -encrypt -pubin -inkey keys/recipient.pub -in secret -out secret.enc

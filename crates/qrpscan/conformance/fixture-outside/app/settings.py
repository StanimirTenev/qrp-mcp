import os
import boto3
from cryptography.hazmat.primitives.asymmetric import rsa
mech = os.environ.get("HSM_SIGN_MECH", "RSA-PSS")
CIPHERS = os.environ["TLS_CIPHERS"]
ALG2 = os.environ["JWT_ALG"]
jwt_alg = os.getenv('JWT_ALG', 'ES256')
ctx.set_ciphers(os.environ["SSL_CIPHERS"])
key_size = os.getenv("KEY_SIZE")
hsm.sign(batch, mechanism=os.environ["HSM_SIGN_MECH"])
secret = os.environ["CIPHER_KEY"]
kms = boto3.client('kms')
resp = kms.sign(KeyId=k, Message=m,
                MessageType='RAW')
resp2 = kms.sign(KeyId=k, SigningAlgorithm='RSASSA_PSS_SHA_256')
sig = client.asymmetric_sign(request={"name": n, "digest": d})
requests.post(url + "/v1/transit/sign/my-key", json=body)
from rfc3161ng import RemoteTimestamper
rt = RemoteTimestamper(url, hashname='sha256')
rt2 = RemoteTimestamper(url)
key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

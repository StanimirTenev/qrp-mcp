const kex = process.env.KEX_ALGORITHMS || "x25519";
const alg = process.env.SIGNING_ALG ?? "ECDSA-P256";
process.env.GRPC_SSL_CIPHER_SUITES = 'HIGH';
const curve = process.env["TLS_CURVES"];

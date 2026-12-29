const crypto = require("crypto");

function stampKeys() {
  return crypto.generateKeyPairSync("ed25519");
}

function sealKeys() {
  return crypto.generateKeyPairSync("rsa", { modulusLength: 3072 });
}

function agree() {
  return crypto.createECDH("prime256v1");
}

function oldTag(body) {
  return crypto.createHash("md5").update(body).digest("hex");
}

module.exports = { stampKeys, sealKeys, agree, oldTag };

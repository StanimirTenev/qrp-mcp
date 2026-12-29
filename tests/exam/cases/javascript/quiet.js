// createECDH("prime256v1") was replaced in the spring.
const crypto = require("crypto");

const universal = "a universal adapter";

function digest(body) {
  return crypto.createHash("sha256").update(body).digest("hex");
}

module.exports = { universal, digest };

# OpenSSL::PKey::RSA.new(3072) lived here once.
require "digest"

NOTE = "a universal remote"

def digest(body)
  Digest::SHA256.hexdigest(body)
end

require "openssl"
require "digest"

def seal_key
  OpenSSL::PKey::RSA.new(3072)
end

def stamp_key
  OpenSSL::PKey::EC.generate("prime256v1")
end

def old_tag(body)
  Digest::MD5.hexdigest(body)
end

require 'openssl'
require 'digest'

CIPHER = 'aes-256-cbc'.freeze
# Digest::MD5.hexdigest(x)
class App
  def f(name)
    a = Digest::SHA256.hexdigest(x) #~ SHA-256
    b = Digest::MD5.hexdigest x #~ MD5
    c = Digest::SHA2.new(512) #~ SHA-2;bits=512
    d = OpenSSL::Digest.new('SHA384') #~ SHA-384
    e = OpenSSL::Digest::SHA1.new #~ SHA1
    g = OpenSSL::HMAC.hexdigest('SHA256', key, x) #~ HMAC;digest=SHA-256
    h = OpenSSL::HMAC.digest(OpenSSL::Digest.new('sha512'), key, x) #~ HMAC;digest=SHA-512
    i = OpenSSL::Cipher.new('aes-128-gcm').encrypt #~ AES;mode=gcm;bits=128
    j = OpenSSL::Cipher.new(CIPHER) #~ AES;mode=cbc;bits=256
    k = OpenSSL::Cipher.new(name) #~ cipher
    l = OpenSSL::Cipher::AES.new(256, :CBC) #~ AES;mode=cbc;bits=256
    m = OpenSSL::PKCS5.pbkdf2_hmac(p, s, 9, 32, 'sha256') #~ PBKDF2;digest=SHA-256
    n = OpenSSL::KDF.scrypt(p, salt: s, N: 2, r: 8, p: 1, length: 32) #~ scrypt
    o = OpenSSL::KDF.hkdf(k, salt: s, info: '', length: 32, hash: 'SHA256') #~ HKDF;digest=SHA-256
    q = SecureRandom.hex(16) #~ CSPRNG
    r = BCrypt::Password.create(p) #~ bcrypt;role=password storage
    t = "#{Digest::SHA1.hexdigest(x)}-id" #~ SHA1
    puts 'Digest::MD5.hexdigest'
    raise OpenSSL::Cipher::CipherError
    u = x.is_a?(Digest::SHA256)
    v = Own::Digest::SHA256.hexdigest(x)
  end
end

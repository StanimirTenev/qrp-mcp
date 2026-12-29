package app;

import java.security.*;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.Mac;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.SecretKeySpec;
import org.apache.commons.codec.digest.DigestUtils;
import org.apache.commons.codec.digest.HmacAlgorithms;
import org.apache.commons.codec.digest.HmacUtils;
import org.bouncycastle.crypto.digests.SHA3Digest;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.generators.*;
import org.bouncycastle.crypto.macs.HMac;
import org.bouncycastle.crypto.modes.GCMBlockCipher;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.factory.PasswordEncoderFactories;
import org.springframework.security.crypto.password.Pbkdf2PasswordEncoder;
import org.springframework.security.crypto.encrypt.Encryptors;

/** MessageDigest.getInstance("MD5") in a comment. */
class App {
    private static final String TRANSFORM = "AES/CBC/PKCS5Padding";
    MessageDigest sha256;
    BCryptPasswordEncoder encoder;

    void f(String algorithm) throws Exception {
        MessageDigest a = MessageDigest.getInstance("SHA-256"); //~ SHA-256
        MessageDigest b = MessageDigest.getInstance(algorithm); //~ hash
        Cipher c = Cipher.getInstance("AES/GCM/NoPadding"); //~ AES;mode=gcm
        Cipher d = Cipher.getInstance(TRANSFORM); //~ AES;mode=cbc
        String inner = "DESede/ECB/PKCS5Padding";
        Cipher e = Cipher.getInstance(inner, "BC"); //~ 3DES;mode=ecb
        Cipher rsa = Cipher.getInstance("RSA/ECB/PKCS1Padding");
        Cipher unknown = Cipher.getInstance(algorithm);
        Mac g = Mac.getInstance("HmacSHA512"); //~ HMAC;digest=SHA-512
        SecretKeyFactory h = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256"); //~ PBKDF2;digest=SHA-256
        KeyGenerator i = KeyGenerator.getInstance("ChaCha20"); //~ ChaCha20
        SecretKeySpec j = new SecretKeySpec(k, "Blowfish"); //~ Blowfish
        Object pbe = SecretKeyFactory.getInstance("PBEWithMD5AndDES"); //~ DES;digest=MD5
        String l = DigestUtils.sha1Hex(x); //~ SHA1
        String m = new HmacUtils(HmacAlgorithms.HMAC_SHA_256, k).hmacHex(x); //~ HMAC;digest=SHA-256
        Object n = new SHA3Digest(256); //~ SHA-3
        Object o = new HMac(new SHA256Digest()); //~ HMAC;digest=SHA-256
        Object p = new GCMBlockCipher(new AESEngine()); //~ AES;mode=gcm
        byte[] q = SCrypt.generate(p, s, 16384, 8, 1, 32); //~ scrypt
        Object r = new Argon2BytesGenerator(); //~ Argon2
        Object s = new HKDFBytesGenerator(new SHA256Digest()); //~ HKDF;digest=SHA-256
        encoder = new BCryptPasswordEncoder(12); //~ bcrypt;role=password storage
        Object t = Argon2PasswordEncoder.defaultsForSpringSecurity_v5_8(); //~ Argon2;role=password storage
        Object u = new Pbkdf2PasswordEncoder("x", 16, 310000, 256); //~ PBKDF2;role=password storage
        Object v = PasswordEncoderFactories.createDelegatingPasswordEncoder(); //~ bcrypt
        Object w = Encryptors.stronger(p, s); //~ AES;mode=gcm
        SecureRandom y = new SecureRandom(); //~ CSPRNG
        log.info("MessageDigest.getInstance(\"MD5\") failed");
        if (o instanceof HMac) { }
        Object type = SHA3Digest.class;
        String[] table = {"SHA-256", "AES/GCM/NoPadding"};
    }
}

import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;

class Seal {
    Signature stamp() throws Exception {
        return Signature.getInstance("SHA256withECDSA");
    }

    Signature seal() throws Exception {
        return Signature.getInstance("SHA256withRSA");
    }

    KeyAgreement agree() throws Exception {
        return KeyAgreement.getInstance("ECDH");
    }

    Cipher wrap() throws Exception {
        return Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
    }

    KeyPairGenerator pq() throws Exception {
        return KeyPairGenerator.getInstance("ML-DSA-65");
    }

    MessageDigest old() throws Exception {
        return MessageDigest.getInstance("MD5");
    }
}

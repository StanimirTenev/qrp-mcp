import java.security.MessageDigest
import javax.crypto.Cipher as C
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder

const val NAME = "SHA-512"
fun f(x: ByteArray, encoder: BCryptPasswordEncoder) {
    val a = MessageDigest.getInstance(NAME).digest(x) //~ SHA-512
    val b = C.getInstance("ChaCha20-Poly1305") //~ ChaCha20-Poly1305
    val c = BCryptPasswordEncoder() //~ bcrypt
    val d: BCryptPasswordEncoder = encoder
    val e = "MessageDigest"
}

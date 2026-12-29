<html><p>Don't md5($x) here</p>
<?php
namespace App;
use phpseclib3\Crypt\AES;

const METHOD = 'aes-256-cbc';
// md5($x)
class App {
    public function hash($x) { return $this->hash($x); }
    function f($algo) {
        $a = hash('sha256', $x); //~ SHA-256
        $b = \hash($algo, $x); //~ hash
        $c = md5($x); //~ MD5
        $d = sha1_file($x); //~ SHA1
        $e = hash_hmac('sha512', $x, $k); //~ HMAC;digest=SHA-512
        $f = hash_pbkdf2('sha256', $p, $s, 9); //~ PBKDF2;digest=SHA-256
        $g = hash_hkdf('sha256', $k); //~ HKDF;digest=SHA-256
        $h = openssl_encrypt($x, 'aes-128-gcm', $k, 0, $iv, $tag); //~ AES;mode=gcm;bits=128
        $i = openssl_decrypt($x, METHOD, hash('sha256', $k)); //~ AES;mode=cbc;bits=256,SHA-256
        $j = openssl_digest($x, 'sha3-512'); //~ SHA3-512
        $l = password_hash($p, PASSWORD_BCRYPT); //~ bcrypt;role=password storage
        $m = password_hash($p, PASSWORD_ARGON2ID); //~ Argon2
        $n = password_hash($p, PASSWORD_DEFAULT); //~ password hash;role=password storage
        $o = password_verify($p, $h); //~ password hash
        $q = sodium_crypto_secretbox($x, $n, $k); //~ XSalsa20-Poly1305
        $r = sodium_crypto_generichash($x); //~ BLAKE2b
        $s = sodium_crypto_pwhash_str($p, 3, 1024); //~ Argon2;role=password storage
        $t = random_bytes(16); //~ CSPRNG
        $u = new AES('ctr'); //~ AES;mode=ctr
        echo 'md5($x)', $obj->md5($x), Own::sha1($x);
        $names = ['sha256', 'md5'];
        if (function_exists('hash_hmac') && in_array('sha256', hash_algos())) { }
    }
}
?>
<p>It's sha1($x)</p>

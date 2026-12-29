<?php
function seal_key() {
    return openssl_pkey_new(["private_key_type" => OPENSSL_KEYTYPE_RSA, "private_key_bits" => 3072]);
}

function stamp($body, $secret) {
    return sodium_crypto_sign_detached($body, $secret);
}

function old_tag($body) {
    return md5($body);
}

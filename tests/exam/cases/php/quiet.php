<?php
// OPENSSL_KEYTYPE_RSA was used by the first version.
$note = "a universal note";

function digest($body) {
    return hash("sha256", $body);
}

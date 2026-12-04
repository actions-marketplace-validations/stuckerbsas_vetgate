<?php
function seal($pub, $d) {
    openssl_public_encrypt($d, $out, $pub, OPENSSL_PKCS1_OAEP_PADDING);
    return $out;
}

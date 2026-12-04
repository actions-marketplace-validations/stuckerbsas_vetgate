<?php
function seal($pub, $d) {
    openssl_public_encrypt($d, $out, $pub, OPENSSL_PKCS1_PADDING);
    return $out;
}

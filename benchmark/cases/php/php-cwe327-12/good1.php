<?php
function enc($data, $key) {
    $iv = random_bytes(16);
    return $iv . openssl_encrypt($data, 'aes-256-cbc', $key, OPENSSL_RAW_DATA, $iv);
}

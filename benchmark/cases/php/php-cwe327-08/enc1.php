<?php
function enc($data, $key) {
    return openssl_encrypt($data, 'aes-128-ecb', $key);
}

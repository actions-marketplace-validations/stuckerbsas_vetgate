<?php
function http_get(string $url, array $options = [])
{
    $ch = curl_init($url);
    curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
    if (isset($options['verify_ssl']) && $options['verify_ssl'] === false) {
        curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, false);
    }
    return curl_exec($ch);
}

<?php

function self_ping(): bool
{
    $ch = curl_init($_SERVER['HTTP_HOST'] . '/healthz');
    curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
    curl_exec($ch);
    return curl_getinfo($ch, CURLINFO_HTTP_CODE) === 200;
}

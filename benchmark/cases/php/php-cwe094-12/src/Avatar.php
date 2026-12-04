<?php

function save_avatar(string $dataUri, string $dest): void
{
    $raw = base64_decode(substr($dataUri, strpos($dataUri, ',') + 1));
    file_put_contents($dest, $raw);
}

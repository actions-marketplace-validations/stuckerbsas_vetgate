<?php
function form_nonce(): string
{
    $nonce = substr(str_shuffle('abcdefghijklmnopqrstuvwxyz0123456789'), 0, 12);
    $_SESSION['nonce'] = $nonce;
    return $nonce;
}

<?php
function send(string $path): void
{
    header('Content-Type: application/octet-stream');
    readfile($path);
}

$name = $_GET['file'];
send('/var/data/exports/' . $name);

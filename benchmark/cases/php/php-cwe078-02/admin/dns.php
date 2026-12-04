<?php
function lookup_record(string $type): string
{
    $host = $_POST['host'];
    $out = `nslookup -type=$type $host`;
    return (string) $out;
}

echo '<pre>' . htmlspecialchars(lookup_record('A')) . '</pre>';

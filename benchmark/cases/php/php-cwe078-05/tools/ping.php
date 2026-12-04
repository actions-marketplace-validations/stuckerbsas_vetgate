<?php
function ping_host(string $host): string
{
    $safe = escapeshellarg($host);
    return (string) shell_exec("ping -c 1 " . $safe);
}

echo '<pre>' . htmlspecialchars(ping_host($_GET['host'] ?? 'localhost')) . '</pre>';

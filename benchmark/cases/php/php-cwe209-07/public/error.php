<?php
function show_error(Throwable $e): void
{
    $id = bin2hex(random_bytes(4));
    error_log($id . ' ' . $e);
    echo '<h1>Something broke</h1><p>Reference: ' . $id . '</p>';
}

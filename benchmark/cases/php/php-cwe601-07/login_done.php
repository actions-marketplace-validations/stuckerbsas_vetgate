<?php
$allowed = ['/', '/profile', '/orders'];
$next = $_GET['next'] ?? '/';
if (!in_array($next, $allowed, true)) {
    $next = '/';
}
header('Location: ' . $next);
exit;

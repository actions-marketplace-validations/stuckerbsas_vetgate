<?php
session_start();
setcookie('session', session_id(), [
    'expires' => time() + 3600,
    'path' => '/',
    'secure' => true,
    'httponly' => true,
    'samesite' => 'Strict',
]);
header('Location: /home');

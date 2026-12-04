<?php
session_start();
require 'inc/db.php';

$st = $pdo->prepare('SELECT id, pass FROM users WHERE email = ?');
$st->execute([$_POST['email']]);
$u = $st->fetch();
if ($u && password_verify($_POST['password'], $u['pass'])) {
    $_SESSION['uid'] = $u['id'];
    header('Location: /home');
    exit;
}
echo 'bad login';

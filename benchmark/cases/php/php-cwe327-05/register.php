<?php
require 'inc/db.php';
$hash = password_hash($_POST['password'], PASSWORD_DEFAULT);
$stmt = $pdo->prepare('INSERT INTO users (email, pass) VALUES (?, ?)');
$stmt->execute([$_POST['email'], $hash]);

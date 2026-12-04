<?php
require 'inc/db.php';
$email = $_POST['email'];
$hash = md5($_POST['password']);
$stmt = $pdo->prepare('INSERT INTO users (email, pass) VALUES (?, ?)');
$stmt->execute([$email, $hash]);

<?php
require __DIR__ . '/inc/db.php';

function signup_user(PDO $pdo): int
{
    $name = trim($_POST['name']);
    $hash = password_hash($_POST['password'], PASSWORD_DEFAULT);
    $isAdmin = $_POST['is_admin'] ?? 0;
    $st = $pdo->prepare('INSERT INTO users (name, pass, is_admin) VALUES (?, ?, ?)');
    $st->execute([$name, $hash, $isAdmin]);
    return (int) $pdo->lastInsertId();
}

signup_user($pdo);

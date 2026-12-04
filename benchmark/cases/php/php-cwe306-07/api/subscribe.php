<?php
session_start();
require __DIR__ . '/../inc/db.php';

if (empty($_SESSION['user_id'])) {
    http_response_code(401);
    exit;
}
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $stmt = $pdo->prepare('INSERT INTO subscribers (email) VALUES (?)');
    $stmt->execute([$_POST['email']]);
}

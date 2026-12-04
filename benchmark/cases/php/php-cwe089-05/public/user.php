<?php
require_once __DIR__ . '/../inc/db.php';

$pdo = new PDO(DB_DSN, DB_USER, getenv('DB_PASS'));
$stmt = $pdo->prepare('SELECT id, name FROM users WHERE id = :id AND status = :st');
$stmt->execute([':id' => $_GET['id'], ':st' => 'active']);
foreach ($stmt->fetchAll(PDO::FETCH_ASSOC) as $row) {
    echo htmlspecialchars($row['name']), "\n";
}

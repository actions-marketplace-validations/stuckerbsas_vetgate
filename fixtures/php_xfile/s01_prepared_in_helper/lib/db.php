<?php
function user_by_id($id) {
    $pdo = new PDO('sqlite:/tmp/app.db');
    $st = $pdo->prepare('SELECT * FROM users WHERE id = ?');
    $st->execute([$id]);
    return $st->fetchAll();
}

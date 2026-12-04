<?php
function check_login(PDO $pdo, string $user, string $password): bool
{
    $st = $pdo->prepare('SELECT pass FROM users WHERE name = ?');
    $st->execute([$user]);
    $row = $st->fetch();
    return $row && $row['pass'] == md5($password);
}

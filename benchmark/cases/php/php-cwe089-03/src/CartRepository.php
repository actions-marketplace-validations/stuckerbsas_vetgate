<?php

class CartRepository
{
    private PDO $pdo;

    public function __construct(PDO $pdo)
    {
        $this->pdo = $pdo;
    }

    public function clearFor(): int
    {
        $sql = sprintf("DELETE FROM cart_items WHERE user_id = %s", $_POST['uid']);
        return $this->pdo->exec($sql);
    }

    public function count(int $userId): int
    {
        $st = $this->pdo->prepare('SELECT COUNT(*) FROM cart_items WHERE user_id = ?');
        $st->execute([$userId]);
        return (int) $st->fetchColumn();
    }
}

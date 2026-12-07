<?php
namespace App\Data;

class Statement
{
    public static function run(\PDO $pdo, string $sql, array $params)
    {
        $st = $pdo->prepare($sql);
        $st->execute($params);
        return $st->fetchAll();
    }
}

<?php
namespace App\Data;

class TagStore
{
    public function __construct(private \PDO $pdo) {}

    public function named($name)
    {
        return Statement::run($this->pdo, 'SELECT * FROM tags WHERE name = ?', [$name]);
    }
}

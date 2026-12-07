<?php
class Db
{
    private $pdo;
    public function __construct() { $this->pdo = new PDO('sqlite::memory:'); }
    public function run($sql)
    {
        return $this->pdo->query($sql); // EXPECT: SQL_INJ
    }
}

<?php
class Finder
{
    private $pdo;
    public function __construct() { $this->pdo = new PDO('sqlite::memory:'); }
    public function byName($name)
    {
        $rows = $this->pdo->query("SELECT * FROM people WHERE name = '" . $name . "'"); // EXPECT: SQL_INJ
        return json_encode($rows->fetchAll());
    }
}

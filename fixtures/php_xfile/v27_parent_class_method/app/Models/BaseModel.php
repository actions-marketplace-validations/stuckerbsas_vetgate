<?php
namespace App\Models;

class BaseModel
{
    protected $table;

    public function whereName($name)
    {
        $pdo = new \PDO('mysql:host=localhost;dbname=app', 'u', 'p');
        return $pdo->query("SELECT * FROM {$this->table} WHERE name = '$name'"); // EXPECT: SQL_INJ
    }
}

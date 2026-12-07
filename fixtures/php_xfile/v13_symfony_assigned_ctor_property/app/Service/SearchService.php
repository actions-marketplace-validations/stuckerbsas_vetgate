<?php
namespace App\Service;

use Doctrine\DBAL\Connection;

class SearchService
{
    private $conn;

    public function __construct(Connection $conn)
    {
        $this->conn = $conn;
    }

    public function lookup($term)
    {
        return $this->conn->executeQuery("SELECT * FROM articles WHERE title LIKE '%" . $term . "%'")->fetchAll(); // EXPECT: SQL_INJ
    }
}

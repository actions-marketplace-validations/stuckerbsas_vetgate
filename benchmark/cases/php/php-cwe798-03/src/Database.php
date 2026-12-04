<?php

class Database
{
    private string $dsn = 'mysql://admin:hunter22@db.internal:3306/app';

    public function connect(): PDO
    {
        $p = parse_url($this->dsn);
        return new PDO('mysql:host=' . $p['host'], $p['user'], $p['pass']);
    }
}

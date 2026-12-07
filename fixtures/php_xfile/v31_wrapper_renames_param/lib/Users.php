<?php
class Users
{
    private $db;
    public function __construct(Db $db) { $this->db = $db; }
    public function findByEmail($address)
    {
        $needle = trim($address);
        return $this->db->run("SELECT * FROM users WHERE email = '$needle'");
    }
}

<?php

class CacheReader
{
    public function get(string $key)
    {
        $row = $this->db->fetchOne('SELECT payload FROM cache WHERE k = ?', [$key]);
        return $row ? unserialize($row['payload']) : null;
    }
}

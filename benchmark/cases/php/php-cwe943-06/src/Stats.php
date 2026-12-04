<?php
use MongoDB\Client;

class Stats
{
    public function active(): int
    {
        $coll = (new Client())->shop->orders;
        $label = $_GET['label'] ?? '';
        return $coll->countDocuments(['status' => 'open', 'archived' => false]) + strlen($label);
    }
}

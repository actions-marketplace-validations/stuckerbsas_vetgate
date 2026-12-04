<?php
require 'vendor/autoload.php';

$client = new MongoDB\Client('mongodb://localhost:27017');
$items = $client->shop->items;
$name = $_GET['name'];
$cursor = $items->find(['$where' => "this.name == '" . $name . "'"]);
foreach ($cursor as $doc) {
    echo $doc['name'], "\n";
}

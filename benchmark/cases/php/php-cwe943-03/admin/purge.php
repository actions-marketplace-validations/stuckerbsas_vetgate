<?php
use MongoDB\Client;

$collection = (new Client())->logs->entries;
$filter = $_POST['filter'];
$collection->deleteMany($filter);
echo 'done';

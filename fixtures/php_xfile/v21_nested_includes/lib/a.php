<?php
require __DIR__ . '/b.php';
function show_item($item) {
    $rows = fetch_item($item);
    print_r($rows);
}

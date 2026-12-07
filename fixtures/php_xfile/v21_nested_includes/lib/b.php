<?php
function fetch_item($item) {
    $db = new PDO('sqlite:/tmp/app.db');
    return $db->query("SELECT * FROM items WHERE sku = '$item'")->fetchAll(); // EXPECT: SQL_INJ
}

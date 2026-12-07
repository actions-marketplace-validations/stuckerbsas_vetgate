<?php
function find_products($term) {
    $link = mysql_connect('localhost', 'root', '');
    return mysql_query("SELECT * FROM products WHERE title LIKE '%$term%'", $link); // EXPECT: SQL_INJ
}

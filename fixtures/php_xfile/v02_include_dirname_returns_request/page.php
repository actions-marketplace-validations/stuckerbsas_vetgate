<?php
include dirname(__FILE__) . '/inc/params.php';
$conn = new mysqli('localhost', 'u', 'p', 'blog');
$name = param('name');
$res = $conn->query("SELECT * FROM posts WHERE author = '$name'"); // EXPECT: SQL_INJ

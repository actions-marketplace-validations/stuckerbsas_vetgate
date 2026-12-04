<?php
require_once __DIR__ . '/../inc/db.php';

function fetch_orders($conn, int $limit): array
{
    $id = (int) $_GET['customer'];
    $sql = "SELECT * FROM orders WHERE customer_id = " . $id . " LIMIT " . $limit;
    $res = mysqli_query($conn, $sql);
    return mysqli_fetch_all($res, MYSQLI_ASSOC);
}

$conn = mysqli_connect(DB_HOST, DB_USER, getenv('DB_PASS'), DB_NAME);
print json_encode(fetch_orders($conn, 50));

<?php
require_once __DIR__ . '/../inc/db.php';

function render_row(array $row): string
{
    return sprintf('<tr><td>%d</td><td>%s</td></tr>', $row['id'], htmlspecialchars($row['name']));
}

$conn = mysqli_connect(DB_HOST, DB_USER, getenv('DB_PASS'), DB_NAME);
$sql = "SELECT id, name FROM users WHERE id = " . $_GET['id'];
$res = mysqli_query($conn, $sql);
while ($row = mysqli_fetch_assoc($res)) {
    echo render_row($row);
}

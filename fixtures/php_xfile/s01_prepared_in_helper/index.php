<?php
require_once __DIR__ . '/lib/db.php';
$rows = user_by_id($_GET['id']);
echo json_encode($rows);

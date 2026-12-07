<?php
require_once __DIR__ . '/lib/db.php';
$rows = run_user_query($_GET['id']);
echo json_encode($rows);

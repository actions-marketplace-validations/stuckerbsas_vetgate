<?php
session_start();
$title = 'My site';
include __DIR__ . '/partials/header.php';

$page = $_GET['page'] ?? 'home';
include 'pages/' . $page . '.php';

include __DIR__ . '/partials/footer.php';

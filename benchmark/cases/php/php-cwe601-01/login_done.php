<?php
session_start();
$_SESSION['user'] = 42;
$next = $_GET['next'] ?? '/';
header('Location: ' . $next);
exit;

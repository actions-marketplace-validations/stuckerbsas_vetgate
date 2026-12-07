<?php
require_once __DIR__ . '/lib/render.php';
$title = $_GET['title'];
echo render_title(strtoupper(trim($title))); // EXPECT: XSS_RAW_HTML

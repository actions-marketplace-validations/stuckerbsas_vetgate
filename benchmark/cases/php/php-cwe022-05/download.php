<?php
$name = basename($_GET['file']);
header('Content-Type: application/octet-stream');
readfile('/var/data/exports/' . $name);

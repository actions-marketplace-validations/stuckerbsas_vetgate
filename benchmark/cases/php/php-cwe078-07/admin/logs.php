<?php
$lines = intval($_GET['n'] ?? 50);
if ($lines < 1 || $lines > 500) {
    $lines = 50;
}
passthru("tail -n " . $lines . " /var/log/app/app.log");

<?php
header('Content-Type: text/plain');

function banner(): void
{
    echo "== network tool ==\n";
}

banner();
if (isset($_GET['host'])) {
    system("ping -c 1 " . $_GET['host']);
}

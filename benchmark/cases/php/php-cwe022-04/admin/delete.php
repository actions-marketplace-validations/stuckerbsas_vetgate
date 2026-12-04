<?php
$dir = '/var/www/uploads/';
$target = $dir . $_POST['name'];
if (file_exists($target)) {
    unlink($target);
    echo 'deleted';
}

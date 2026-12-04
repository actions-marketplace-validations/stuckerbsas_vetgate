<?php
$dir = __DIR__ . '/uploads/';
if (isset($_FILES['file'])) {
    $name = $_FILES['file']['name'];
    move_uploaded_file($_FILES['file']['tmp_name'], $dir . $name);
    echo 'Uploaded ' . htmlspecialchars($name);
}

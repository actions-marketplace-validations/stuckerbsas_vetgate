<?php
$q = $_GET['q'];
if (preg_match('/^(a+)+$/', $q)) {
    echo "ok";
}

<?php
require_once 'lib/Evaluator.php';
$e = new Evaluator();
echo $e->run($_POST['expr']);

<?php
$s = str_repeat('a', 30) . '!';
echo preg_match('/^(a+)+$/', $s);

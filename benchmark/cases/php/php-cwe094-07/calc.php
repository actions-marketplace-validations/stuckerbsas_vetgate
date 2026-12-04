<?php
$n = (int) $_GET['n'];
$out = eval('return ' . ($n * 2) . ';');
echo $out;

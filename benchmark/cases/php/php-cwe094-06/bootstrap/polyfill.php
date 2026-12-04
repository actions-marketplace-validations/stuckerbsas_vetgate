<?php
if (!function_exists('str_contains')) {
    eval('function str_contains($h, $n) { return $n === "" || strpos($h, $n) !== false; }');
}
echo str_contains($_GET['q'] ?? '', 'a') ? 'yes' : 'no';

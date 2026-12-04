<?php
$raw = $_COOKIE['cart'] ?? '';
$cart = unserialize($raw, ['allowed_classes' => false]);
echo is_array($cart) ? count($cart) : 0;

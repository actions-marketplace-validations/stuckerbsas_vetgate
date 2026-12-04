<?php
class Cart
{
    public array $items = [];
}

$cart = isset($_COOKIE['cart']) ? unserialize($_COOKIE['cart']) : new Cart();
echo count($cart->items);

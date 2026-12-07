<?php
namespace App\Support;

class Input
{
    public static function get($key, $default = null)
    {
        return $_GET[$key] ?? $default;
    }
}

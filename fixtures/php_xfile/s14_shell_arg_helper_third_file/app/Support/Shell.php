<?php
namespace App\Support;

class Shell
{
    public static function arg($value): string
    {
        return escapeshellarg((string) $value);
    }
}

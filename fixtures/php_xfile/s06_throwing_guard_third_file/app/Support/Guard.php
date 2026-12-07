<?php
namespace App\Support;

class Guard
{
    public static function assertNumeric($value): void
    {
        if (!is_numeric($value)) {
            throw new \InvalidArgumentException('numeric value required');
        }
    }
}

<?php
namespace App\Validation;

class Params
{
    public static function positiveInt($raw): int
    {
        $value = filter_var($raw, FILTER_VALIDATE_INT);
        if ($value === false || $value < 1) {
            throw new \DomainException('positive integer expected');
        }
        return $value;
    }
}

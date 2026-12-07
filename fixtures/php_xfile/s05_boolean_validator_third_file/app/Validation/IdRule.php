<?php
namespace App\Validation;

class IdRule
{
    public static function isValid($id): bool
    {
        return preg_match('/^[0-9]+$/', (string) $id) === 1;
    }
}

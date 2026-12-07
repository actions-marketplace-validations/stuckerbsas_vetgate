<?php
namespace App\Support;

class SortColumns
{
    private const ALLOWED = ['name', 'created_at', 'price'];

    public static function pick($column)
    {
        if (in_array($column, self::ALLOWED, true)) {
            return $column;
        }
        return 'name';
    }
}

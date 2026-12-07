<?php
namespace App\Export;

use Illuminate\Support\Facades\DB;

class CsvExport
{
    private $table;

    public function __construct($table)
    {
        $this->table = $table;
    }

    public function dump()
    {
        return DB::select('SELECT * FROM ' . $this->table); // EXPECT: SQL_INJ
    }
}

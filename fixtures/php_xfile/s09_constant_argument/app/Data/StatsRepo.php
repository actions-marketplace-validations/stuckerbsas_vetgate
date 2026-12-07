<?php
namespace App\Data;

use Illuminate\Support\Facades\DB;

class StatsRepo
{
    public function forRegion($region)
    {
        return DB::select("SELECT * FROM stats WHERE region = '$region'");
    }
}

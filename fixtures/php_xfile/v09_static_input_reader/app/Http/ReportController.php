<?php
namespace App\Http;

use App\Support\Input;
use Illuminate\Support\Facades\DB;

class ReportController
{
    public function sales()
    {
        $region = Input::get('region');
        return DB::select("SELECT * FROM sales WHERE region = '$region'"); // EXPECT: SQL_INJ
    }
}

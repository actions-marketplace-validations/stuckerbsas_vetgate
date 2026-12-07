<?php
namespace App\Data;

use App\Contracts\Counter;
use Illuminate\Support\Facades\DB;

class DbCounter implements Counter
{
    public function forUser($id)
    {
        $id = (int) $id;
        return DB::select("SELECT COUNT(*) FROM events WHERE user_id = $id");
    }
}

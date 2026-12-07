<?php
namespace App\Data;

use Illuminate\Support\Facades\DB;

class ItemRepo
{
    public function byId($id)
    {
        return DB::select("SELECT * FROM items WHERE id = " . $id);
    }
}

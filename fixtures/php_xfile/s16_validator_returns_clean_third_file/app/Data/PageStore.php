<?php
namespace App\Data;

use Illuminate\Support\Facades\DB;

class PageStore
{
    public function find($page)
    {
        return DB::select("SELECT * FROM pages WHERE number = " . $page);
    }
}

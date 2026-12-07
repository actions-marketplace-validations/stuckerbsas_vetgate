<?php
namespace App\Data;

use Illuminate\Support\Facades\DB;

class PostStore
{
    public function find($id)
    {
        return DB::select("SELECT * FROM posts WHERE id = $id");
    }
}

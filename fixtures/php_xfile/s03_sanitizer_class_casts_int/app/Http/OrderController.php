<?php
namespace App\Http;

use App\Support\Clean;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;

class OrderController
{
    public function show(Request $request)
    {
        $id = Clean::id($request->input('id'));
        return DB::select("SELECT * FROM orders WHERE id = $id");
    }
}

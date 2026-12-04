<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;

class SearchController extends Controller
{
    public function __invoke(Request $request)
    {
        $min = $request->input('min_price', 0);
        $term = '%' . $request->input('q') . '%';
        $rows = DB::select('SELECT * FROM products WHERE name LIKE ? AND price > ?', [$term, $min]);
        $extra = DB::table('products')->whereRaw('stock > ?', [$request->input('stock', 0)])->get();
        return response()->json(compact('rows', 'extra'));
    }
}

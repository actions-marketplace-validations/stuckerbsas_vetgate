<?php
namespace App\Http;

use App\Data\ProductQuery;
use App\Support\SortColumns;
use Illuminate\Http\Request;

class ProductController
{
    public function index(Request $request, ProductQuery $q)
    {
        return $q->sorted(SortColumns::pick($request->input('sort')));
    }
}

<?php

namespace App\Http\Controllers;

use App\Models\Product;
use Illuminate\Http\Request;

class ProductController extends Controller
{
    public function index(Request $request)
    {
        $sort = $request->input('sort', 'name');
        $q = Product::query()->where('active', 1);
        $q->orderByRaw($sort . ' DESC');
        return view('products.index', ['products' => $q->paginate(20)]);
    }
}

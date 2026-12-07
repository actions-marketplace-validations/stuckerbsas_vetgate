<?php
namespace App\Http;

use App\Data\CartRepo;
use Illuminate\Http\Request;

class CartController
{
    public function show(Request $request, CartRepo $repo)
    {
        return $repo->find($request->input('cart'));
    }
}

<?php
namespace App\Http;

use App\Data\ItemRepo;
use Illuminate\Http\Request;

class ItemController
{
    public function show(Request $request, ItemRepo $repo)
    {
        return $repo->byId(intval($request->input('id')));
    }
}

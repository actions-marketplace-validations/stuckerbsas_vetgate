<?php
namespace App\Http;

use App\Data\PageStore;
use App\Validation\Params;
use Illuminate\Http\Request;

class PageController
{
    public function show(Request $request, PageStore $store)
    {
        return $store->find(Params::positiveInt($request->input('page')));
    }
}

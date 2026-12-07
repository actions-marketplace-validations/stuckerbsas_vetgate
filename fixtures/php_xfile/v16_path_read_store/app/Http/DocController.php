<?php
namespace App\Http;

use App\Storage\FileStore;
use Illuminate\Http\Request;

class DocController
{
    public function show(Request $request, FileStore $store)
    {
        return $store->read($request->get('doc'));
    }
}

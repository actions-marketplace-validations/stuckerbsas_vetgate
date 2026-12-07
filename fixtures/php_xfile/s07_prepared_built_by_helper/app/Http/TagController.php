<?php
namespace App\Http;

use App\Data\TagStore;
use Illuminate\Http\Request;

class TagController
{
    public function index(Request $request, TagStore $tags)
    {
        return $tags->named($request->input('name'));
    }
}

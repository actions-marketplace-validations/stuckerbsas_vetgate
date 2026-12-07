<?php
namespace App\Http;

use App\Data\PostStore;
use App\Validation\IdRule;
use Illuminate\Http\Request;

class PostController
{
    public function show(Request $request, PostStore $store)
    {
        $id = $request->input('id');
        if (!IdRule::isValid($id)) {
            return response('bad id', 422);
        }
        return $store->find($id);
    }
}

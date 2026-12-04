<?php
use MongoDB\BSON\ObjectId;
use MongoDB\Client;

class Fetch
{
    public function one(\Illuminate\Http\Request $request)
    {
        $coll = (new Client())->shop->products;
        $id = new ObjectId((string) $request->input('id'));
        return $coll->findOne(['_id' => $id, 'email' => (string) $request->input('email')]);
    }
}

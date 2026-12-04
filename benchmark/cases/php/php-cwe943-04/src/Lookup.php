<?php
use MongoDB\Client;

class Lookup
{
    public function byField(\Illuminate\Http\Request $request)
    {
        $coll = (new Client())->crm->contacts;
        return $coll->findOne([$request->input('field') => 'active']);
    }
}

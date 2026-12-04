<?php
use MongoDB\Client;

class UserStore
{
    public function search(\Illuminate\Http\Request $request)
    {
        $users = (new Client())->shop->users;
        return $users->find($request->all())->toArray();
    }
}

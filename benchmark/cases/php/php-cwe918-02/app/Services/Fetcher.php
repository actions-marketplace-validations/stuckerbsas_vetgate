<?php

namespace App\Services;

use Illuminate\Http\Request;

class Fetcher
{
    public function pull(Request $request)
    {
        $ch = curl_init();
        $target = $request->input('target');
        curl_setopt($ch, CURLOPT_URL, $target);
        curl_setopt($ch, CURLOPT_RETURNTRANSFER, 1);
        return curl_exec($ch);
    }
}

<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Http;

class PreviewController extends Controller
{
    public function show(Request $request)
    {
        $url = $request->input('callback');
        $response = Http::timeout(5)->get($url);
        return response($response->body());
    }
}

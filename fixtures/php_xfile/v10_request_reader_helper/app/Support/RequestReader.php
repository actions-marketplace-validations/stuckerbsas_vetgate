<?php
namespace App\Support;

use Illuminate\Http\Request;

class RequestReader
{
    public function value(Request $request, string $key)
    {
        return $request->input($key);
    }
}

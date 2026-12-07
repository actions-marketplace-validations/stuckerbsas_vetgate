<?php
namespace App\Http;

use App\Contracts\Counter;
use Illuminate\Http\Request;

class CountController
{
    public function __construct(private Counter $counter) {}

    public function show(Request $request)
    {
        return $this->counter->forUser($request->input('user'));
    }
}

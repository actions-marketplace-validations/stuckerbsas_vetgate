<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;

class AvatarController extends Controller
{
    public function store(Request $request)
    {
        $file = $request->file('avatar');
        $file->move(public_path('uploads'), $file->getClientOriginalName());
        return back();
    }
}

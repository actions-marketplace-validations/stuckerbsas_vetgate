<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;

class DocumentController extends Controller
{
    public function store(Request $request)
    {
        $doc = $request->file('doc');
        $doc->storeAs('documents', $doc->getClientOriginalName());
        return response()->json(['ok' => true]);
    }
}

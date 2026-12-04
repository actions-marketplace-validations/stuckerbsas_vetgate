<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\Storage;

class FileController extends Controller
{
    public function get(Request $request)
    {
        $path = $request->input('path');
        return Storage::download($path);
    }

    public function list()
    {
        return Storage::files('public');
    }
}

<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;

class SettingsController extends Controller
{
    public function back(Request $request)
    {
        return redirect('/settings/' . $request->input('section'));
    }
}

<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;

class WizardController extends Controller
{
    public function resume(Request $request)
    {
        $state = unserialize($request->input('state'));
        return view('wizard.step', ['state' => $state]);
    }
}

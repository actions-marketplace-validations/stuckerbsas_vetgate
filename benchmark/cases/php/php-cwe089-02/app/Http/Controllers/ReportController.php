<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;

class ReportController extends Controller
{
    public function byEmail(Request $request)
    {
        $email = $request->query('email');
        $rows = DB::select("SELECT * FROM subscribers WHERE email = '" . $email . "'");
        return response()->json(['data' => $rows, 'count' => count($rows)]);
    }

    public function total()
    {
        return DB::select('SELECT COUNT(*) AS c FROM subscribers');
    }
}

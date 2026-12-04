<?php

namespace App\Http\Controllers\Admin;

use App\Models\Customer;

class AdminExportController extends Controller
{
    public function __construct()
    {
        $this->middleware(['auth', 'role:admin']);
    }

    public function customers()
    {
        return response()->streamDownload(function () {
            $out = fopen('php://output', 'w');
            foreach (Customer::all() as $r) {
                fputcsv($out, [$r->id, $r->email]);
            }
        }, 'customers.csv');
    }
}

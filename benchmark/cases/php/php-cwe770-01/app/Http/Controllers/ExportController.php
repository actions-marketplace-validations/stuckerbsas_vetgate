<?php

namespace App\Http\Controllers;

use App\Models\Customer;

class ExportController extends Controller
{
    public function customers()
    {
        $rows = Customer::all();
        return response()->streamDownload(function () use ($rows) {
            $out = fopen('php://output', 'w');
            foreach ($rows as $r) {
                fputcsv($out, [$r->id, $r->email]);
            }
        }, 'customers.csv');
    }
}

<?php

namespace App\Http\Controllers;

class ExportController extends Controller
{
    public function mine()
    {
        $rows = auth()->user()->orders()->paginate(200);
        return response()->streamDownload(function () use ($rows) {
            $out = fopen('php://output', 'w');
            foreach ($rows as $r) {
                fputcsv($out, [$r->id, $r->total]);
            }
        }, 'my-orders.csv');
    }
}

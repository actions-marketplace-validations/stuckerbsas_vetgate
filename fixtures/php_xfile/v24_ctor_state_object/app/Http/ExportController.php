<?php
namespace App\Http;

use App\Export\CsvExport;
use Illuminate\Http\Request;

class ExportController
{
    public function csv(Request $request)
    {
        $export = new CsvExport($request->input('table'));
        return $export->dump();
    }
}

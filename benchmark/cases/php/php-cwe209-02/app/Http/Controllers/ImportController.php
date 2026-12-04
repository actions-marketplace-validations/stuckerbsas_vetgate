<?php

namespace App\Http\Controllers;

class ImportController extends Controller
{
    public function run()
    {
        try {
            $this->importer->handle();
            return response()->json(['ok' => true]);
        } catch (\Throwable $e) {
            return response()->json(['error' => $e->getMessage(), 'trace' => $e->getTrace()], 500);
        }
    }
}

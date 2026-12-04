<?php

namespace App\Http\Controllers;

use Illuminate\Support\Facades\Log;

class ImportController extends Controller
{
    public function run()
    {
        try {
            $this->importer->handle();
            return response()->json(['ok' => true]);
        } catch (\Throwable $e) {
            Log::error('import failed', ['trace' => $e->getTraceAsString()]);
            return response()->json(['error' => 'import failed'], 500);
        }
    }
}
